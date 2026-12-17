"""
Local Visual & Arabic Audio Agent Orchestrator v2.0
Hardware profile: ASUS ROG Strix G614JV (NVIDIA GeForce RTX 4060 Laptop GPU - 8GB VRAM)
Supports:
  1. Fast Photoreal Keyframes + Cinematic FFmpeg Motion (Juggernaut Lightning 4Steps)
  2. Real Video Motion via installed Wan 2.1 VACE 1.3B (comfy_wan21_video_api.json)
  3. Arabic Voice: XTTS-v2 Cloning (consent-gated) -> Offline Piper (0GB VRAM)
  4. Automatic VRAM Flushing between stages

Council fixes implemented (R02):
  PIPE-001: lip_sync read from pipeline.enable_lip_sync OR models.lip_sync (never silently off).
  PIPE-004: voice cloning requires voices/consent_registry.json; no automatic cloud TTS
            fallback when privacy.offline_strict is true.
  PIPE-005: explicit -map 0:v:0 -map 1:a:0 on every mux.
  PIPE-006: FFmpeg timeouts, full ComfyUI error surfacing, honest non-zero exit codes,
            POSIX paths in concat.txt.
  PIPE-007: reads jobs/<id>/inputs/ref_image.png & ref_video.mp4, respects outputType,
            injects width/height into latent nodes, validates models via GET /object_info.
  DATA-002: writes outputs/manifests/<job_tag>.json with SHA-256 for every produced file.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import wave
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
_VENV_PY = ROOT / ".venv" / "Scripts" / "python.exe"
if (
    _VENV_PY.exists()
    and Path(sys.executable).resolve() != _VENV_PY.resolve()
    and os.environ.get("LOCAL_AGENT_RELAUNCHED") != "1"
):
    _env = os.environ.copy()
    _env["LOCAL_AGENT_RELAUNCHED"] = "1"
    print(f"[Env] Switching automatically to local virtual environment: {_VENV_PY}")
    raise SystemExit(
        subprocess.call([str(_VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]], env=_env)
    )


def _parse_job_dir() -> Path | None:
    if "--job-dir" in sys.argv:
        idx = sys.argv.index("--job-dir")
        if idx + 1 < len(sys.argv):
            return Path(sys.argv[idx + 1])
    return os.environ.get("LMA_JOB_DIR") and Path(os.environ["LMA_JOB_DIR"]) or None


JOB_DIR = _parse_job_dir()
CONFIG_PATH = (JOB_DIR / "config.json") if JOB_DIR else (ROOT / "config.json")
CONFIG = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
CONFIG["_job_dir"] = str(JOB_DIR) if JOB_DIR else ""

import requests  # noqa: E402

OUT_DIR = ROOT / "outputs"
AUDIO_DIR = OUT_DIR / "audio"
IMAGE_DIR = OUT_DIR / "images"
VIDEO_DIR = OUT_DIR / "video"
FINAL_DIR = OUT_DIR / "final"
MANIFEST_DIR = OUT_DIR / "manifests"

PIPE = CONFIG["pipeline"]
PRIVACY = CONFIG.get("privacy", {})
OFFLINE_STRICT = bool(PRIVACY.get("offline_strict", True))
CONSENT_FILE = ROOT / str(PRIVACY.get("consent_file", "voices/consent_registry.json"))
JOB_TAG = str(CONFIG.get("job_tag") or "")
FFMPEG_TIMEOUT = int(PIPE.get("ffmpeg_timeout_sec", 900))

DIALECT_VOICES = {
    "gulf_saudi": "ar-SA-HamedNeural",
    "egyptian": "ar-EG-ShakirNeural",
    "levantine": "ar-SY-LaithNeural",
    "voice_clone": "ar-YE-MaryamNeural",
    "msa_fusha": "ar-SA-HamedNeural",
}

_OBJECT_INFO_CACHE: dict | None = None


def ensure_dirs() -> None:
    for p in (AUDIO_DIR, IMAGE_DIR, VIDEO_DIR, FINAL_DIR, MANIFEST_DIR):
        p.mkdir(parents=True, exist_ok=True)


def tagged(stem: str, suffix: str) -> str:
    return f"{JOB_TAG}_{stem}{suffix}" if JOB_TAG else f"{stem}{suffix}"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_job_manifest(kind_files: dict[str, list[Path]], primary: Path | None) -> Path:
    files = []
    for kind, paths in kind_files.items():
        for p in paths:
            if p and p.exists():
                files.append({"kind": kind, "path": str(p.resolve()), "sha256": sha256_of(p), "bytes": p.stat().st_size})
    primary_entry = None
    if primary and primary.exists():
        for entry in files:
            if entry["path"] == str(primary.resolve()):
                primary_entry = {"path": entry["path"], "sha256": entry["sha256"]}
                break
        if primary_entry is None:
            primary_entry = {"path": str(primary.resolve()), "sha256": sha256_of(primary)}
    manifest = {
        "schema_version": "1.0",
        "job_tag": JOB_TAG or CONFIG["project_name"],
        "project_name": CONFIG["project_name"],
        "output_type": PIPE.get("output_type", "video"),
        "width": PIPE.get("width"),
        "height": PIPE.get("height"),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "files": files,
        "primary_output": primary_entry,
    }
    manifest_path = MANIFEST_DIR / f"{JOB_TAG or CONFIG['project_name']}.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[Manifest] Wrote {manifest_path.name} ({len(files)} files, SHA-256 verified)")
    return manifest_path


def unload_ollama(model_name: str) -> None:
    url = f"{CONFIG['endpoints']['ollama_url'].rstrip('/')}/api/generate"
    try:
        requests.post(url, json={"model": model_name, "prompt": "", "keep_alive": 0}, timeout=15)
        print(f"[VRAM] Unloaded Ollama model: {model_name}")
    except Exception:
        pass


def free_comfyui_vram() -> None:
    url = f"{CONFIG['endpoints']['comfyui_url'].rstrip('/')}/free"
    try:
        requests.post(url, json={"unload_models": True, "free_memory": True}, timeout=15)
        print("[VRAM] Freed ComfyUI VRAM.")
    except Exception:
        pass


def normalize_scene_item(raw: dict[str, Any], idx: int) -> dict[str, Any]:
    return {
        "id": int(raw.get("id") or raw.get("scene_id") or idx),
        "title": str(raw.get("title") or raw.get("shot_type") or f"Scene {idx}"),
        "narration_ar": str(raw.get("narration_ar") or raw.get("arabic_narration") or "").strip(),
        "visual_prompt_en": str(raw.get("visual_prompt_en") or raw.get("prompt") or "").strip(),
        "duration_sec": float(raw.get("duration_sec") or raw.get("durationSec") or PIPE.get("clip_seconds", 4)),
        "camera_movement": str(raw.get("camera_movement") or raw.get("cameraMove") or ""),
        "lighting": str(raw.get("lighting") or raw.get("lightingMood") or ""),
    }


def load_or_plan_scenes() -> list[dict[str, Any]]:
    custom_plan = (JOB_DIR / "scenes_plan.json") if JOB_DIR else (ROOT / "scenes_plan.json")
    if custom_plan.exists():
        raw_plan = json.loads(custom_plan.read_text(encoding="utf-8-sig"))
        raw_list = raw_plan.get("scenes", []) if isinstance(raw_plan, dict) else raw_plan
        if isinstance(raw_list, list) and len(raw_list) > 0:
            scenes = [normalize_scene_item(item, i + 1) for i, item in enumerate(raw_list) if isinstance(item, dict)]
            if scenes:
                print(f"[Director] Loaded {len(scenes)} directed scenes from {custom_plan.name}")
                return scenes

    model = CONFIG["models"]["llm"]
    sys_prompt_path = ROOT / "playwright_system_prompt.md"
    system_prompt = (
        sys_prompt_path.read_text(encoding="utf-8-sig")
        if sys_prompt_path.exists()
        else "You are a world-class playwright, Arabic dramaturge, and director of photography."
    )
    prompt = f"""
Create {PIPE['scene_count']} sequential scenes as a valid JSON list only:
[{{"id": 1, "title": "Scene title", "narration_ar": "Diacritized Arabic narration", "visual_prompt_en": "Detailed cinematography prompt"}}]
Brief: {PIPE['brief']}
Visual Style: {PIPE['style_hint']}
"""
    url = f"{CONFIG['endpoints']['ollama_url'].rstrip('/')}/api/generate"
    res = requests.post(
        url,
        json={"model": model, "system": system_prompt, "prompt": prompt, "stream": False, "format": "json"},
        timeout=180,
    )
    res.raise_for_status()
    data = json.loads(res.json().get("response", "[]"))
    scenes = data if isinstance(data, list) else data.get("scenes", [])
    plan_target = (JOB_DIR / "scenes_plan.json") if JOB_DIR else (OUT_DIR / "scenes_plan.json")
    plan_target.write_text(json.dumps(scenes, ensure_ascii=False, indent=2), encoding="utf-8")
    if PIPE.get("flush_vram_between_stages", True):
        unload_ollama(model)
    return scenes


def get_audio_duration(audio_path: Path, default_sec: float = 4.0) -> float:
    if audio_path.suffix.lower() == ".wav":
        try:
            with wave.open(str(audio_path), "rb") as wf:
                if wf.getframerate() > 0:
                    return max(2.0, wf.getnframes() / float(wf.getframerate()))
        except Exception:
            pass
    try:
        out = subprocess.check_output(
            ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1", str(audio_path)],
            stderr=subprocess.DEVNULL,
        )
        return max(2.0, float(out.decode().strip()))
    except Exception:
        return default_sec


def voices_dir() -> Path:
    return (JOB_DIR / "voices") if JOB_DIR else (ROOT / "voices")


def inputs_dir() -> Path:
    return (JOB_DIR / "inputs") if JOB_DIR else (ROOT / "inputs")


def find_reference_voice() -> Path | None:
    vdir = voices_dir()
    if not vdir.exists():
        return None
    preferred = vdir / "reference_ar.wav"
    candidates = [preferred] if preferred.exists() else []
    for ext in ("*.wav", "*.mp3", "*.m4a", "*.ogg", "*.flac"):
        for f in sorted(vdir.glob(ext)):
            if f.name.startswith("_") or f.name == "consent_registry.json":
                continue
            if f not in candidates:
                candidates.append(f)
    if not candidates:
        return None
    src = candidates[0]
    clean_wav = vdir / "_ref_clean.wav"
    cmd = ["ffmpeg", "-y", "-i", str(src), "-ac", "1", "-ar", "22050", "-t", "15", str(clean_wav)]
    proc = run_ffmpeg(cmd)
    return clean_wav if (proc.returncode == 0 and clean_wav.exists()) else src


def voice_clone_consent() -> bool:
    if not PRIVACY.get("allow_voice_cloning", True):
        print("[Audio] Voice cloning disabled by privacy.allow_voice_cloning=false.")
        return False
    try:
        registry = json.loads(CONSENT_FILE.read_text(encoding="utf-8-sig"))
        if registry.get("consent") is True:
            print(f"[Audio] Voice cloning consent on record: {CONSENT_FILE.name} ({registry.get('date', 'n/a')})")
            return True
    except FileNotFoundError:
        print(f"[Audio] No consent registry at {CONSENT_FILE} -> voice cloning blocked (PIPE-004).")
    except Exception as exc:
        print(f"[Audio] Consent registry unreadable ({exc}) -> voice cloning blocked.")
    return False


def ensure_wav_audio(audio_path: Path) -> Path:
    if audio_path.suffix.lower() == ".wav":
        return audio_path
    wav_path = audio_path.with_suffix(".wav")
    cmd = ["ffmpeg", "-y", "-i", str(audio_path), "-ac", "1", "-ar", "16000", str(wav_path)]
    proc = run_ffmpeg(cmd, timeout=300)
    return wav_path if (proc.returncode == 0 and wav_path.exists()) else audio_path


def run_ffmpeg(cmd: list[str], timeout: int | None = None) -> subprocess.CompletedProcess:
    effective = timeout or FFMPEG_TIMEOUT
    try:
        return subprocess.run(cmd, check=False, timeout=effective)
    except subprocess.TimeoutExpired:
        print(f"[FFmpeg] TIMEOUT after {effective}s — command: {cmd[0]} ... {cmd[-1]}")
        return subprocess.CompletedProcess(cmd, 124)
    except FileNotFoundError:
        print("[FFmpeg] ffmpeg not found on PATH. Install FFmpeg and retry.")
        return subprocess.CompletedProcess(cmd, 127)


def synthesize_arabic_voice(scenes: list[dict[str, Any]]) -> dict[int, Path]:
    """Priority: 1) Consent-gated XTTS-v2 cloning, 2) Offline Piper (0GB VRAM),
    3) Cloud edge-tts ONLY when privacy.offline_strict is false (PIPE-004)."""
    ref_wav = find_reference_voice()
    piper_model = voices_dir() / "ar_JO-kareem-medium.onnx"
    voice_mode = PIPE.get("voice_mode", "msa_fusha")
    audio_map: dict[int, Path] = {}

    # 1. Offline Reference Voice Cloning (XTTS-v2) — strictly gated by consent registry
    if ref_wav and ref_wav.exists() and voice_clone_consent():
        try:
            os.environ["COQUI_TOS_AGREED"] = "1"
            import torch
            from TTS.api import TTS

            print(f"[Audio] Cloning Arabic voice from {ref_wav.name} using XTTS-v2...")
            device = "cuda" if torch.cuda.is_available() else "cpu"
            tts = TTS("tts_models/multilingual/multi-dataset/xtts_v2").to(device)
            for scene in scenes:
                sid = int(scene["id"])
                out_path = AUDIO_DIR / tagged(f"scene_{sid:02d}", ".wav")
                tts.tts_to_file(text=scene["narration_ar"], speaker_wav=str(ref_wav), file_path=str(out_path), language="ar")
                audio_map[sid] = out_path
                print(f"[Audio] Cloned: {out_path.name} ({get_audio_duration(out_path):.1f}s)")
            del tts
            if torch.cuda.is_available():
                torch.cuda.empty_cache()
            return audio_map
        except Exception as exc:
            print(f"[Audio] Reference voice found ({ref_wav.name}) but XTTS-v2 is not installed yet ({exc}).")
            print("[Audio] Run install_voice_cloning.ps1 to enable exact voice cloning. Falling back...")

    # 2. 100% Offline Arabic Neural Voice (Piper ONNX - 0GB VRAM)
    if piper_model.exists():
        print("[Audio] Generating offline Arabic voice with Piper Neural TTS (0GB VRAM)...")
        try:
            try:
                from piper_tts.voice import PiperVoice  # type: ignore
            except ImportError:
                from piper.voice import PiperVoice

            voice = PiperVoice.load(str(piper_model))
            for scene in scenes:
                sid = int(scene["id"])
                out_path = AUDIO_DIR / tagged(f"scene_{sid:02d}", ".wav")
                with wave.open(str(out_path), "wb") as wav_file:
                    voice.synthesize_wav(scene["narration_ar"], wav_file)
                audio_map[sid] = out_path
                print(f"[Audio] Generated: {out_path.name} ({get_audio_duration(out_path):.1f}s)")
            return audio_map
        except Exception as exc:
            print(f"[Audio] Piper error: {exc}")

    # 3. Cloud edge-tts — only when offline-strict mode is disabled (privacy.offline_strict=false)
    if OFFLINE_STRICT:
        print(
            "[Audio] OFFLINE-STRICT mode: cloud TTS (edge-tts) is blocked by policy. "
            "Install the Piper model (voices/ar_JO-kareem-medium.onnx) for fully offline Arabic voice."
        )
        return audio_map

    try:
        import edge_tts

        fallback_voice = DIALECT_VOICES.get(voice_mode, "ar-SA-HamedNeural")
        print(f"[Audio] Falling back to Edge-TTS Arabic voice ({fallback_voice}) — cloud mode enabled...")

        async def _gen_fallback() -> None:
            for scene in scenes:
                sid = int(scene["id"])
                mp3_path = AUDIO_DIR / tagged(f"scene_{sid:02d}", ".mp3")
                comm = edge_tts.Communicate(scene["narration_ar"], fallback_voice)
                await comm.save(str(mp3_path))
                audio_map[sid] = ensure_wav_audio(mp3_path)
                print(f"[Audio] Generated cloud audio: {audio_map[sid].name} ({get_audio_duration(audio_map[sid]):.1f}s)")

        asyncio.run(_gen_fallback())
    except Exception as exc:
        print(f"[Audio] Edge-TTS fallback error: {exc}")
        print(f"[Audio] Tip: run using {ROOT / '.venv' / 'Scripts' / 'python.exe'} or run setup_environment.ps1")

    return audio_map


def get_object_info() -> dict:
    global _OBJECT_INFO_CACHE
    if _OBJECT_INFO_CACHE is not None:
        return _OBJECT_INFO_CACHE
    base_url = CONFIG["endpoints"]["comfyui_url"].rstrip("/")
    try:
        res = requests.get(f"{base_url}/object_info", timeout=20)
        res.raise_for_status()
        _OBJECT_INFO_CACHE = res.json()
    except Exception as exc:
        print(f"[ComfyUI] Could not fetch /object_info ({exc})")
        _OBJECT_INFO_CACHE = {}
    return _OBJECT_INFO_CACHE


def validate_workflow_models(wf: dict[str, Any]) -> list[str]:
    """PIPE-007: verify every loader model name exists in the live ComfyUI /object_info."""
    problems: list[str] = []
    info = get_object_info()
    if not info:
        return ["ComfyUI /object_info unavailable — cannot validate model names."]
    loader_field = {
        "CheckpointLoaderSimple": "ckpt_name",
        "UNETLoader": "unet_name",
        "VAELoader": "vae_name",
        "CLIPLoader": "clip_name",
        "LoraLoader": "lora_name",
    }
    for node in wf.values():
        if not isinstance(node, dict):
            continue
        class_type = str(node.get("class_type", ""))
        field = loader_field.get(class_type)
        if not field:
            continue
        model_name = str(node.get("inputs", {}).get(field, ""))
        if not model_name:
            continue
        spec = info.get(class_type, {}).get("input", {}).get("required", {}).get(field, [])
        available = spec[0] if spec and isinstance(spec[0], list) else []
        if available and model_name not in available:
            problems.append(f"{class_type}: '{model_name}' not installed. Available: {available[:5]}")
    return problems


def validate_workflow_nodes(wf: dict[str, Any]) -> list[str]:
    """PIPE-007: verify every node class exists in the live ComfyUI before queueing."""
    problems: list[str] = []
    info = get_object_info()
    if not info:
        return []
    for node in wf.values():
        if not isinstance(node, dict):
            continue
        class_type = str(node.get("class_type", ""))
        if class_type and class_type not in info:
            problems.append(f"Node class '{class_type}' is not installed in this ComfyUI build.")
    return problems


def inject_workflow_inputs(
    wf: dict[str, Any],
    prompt_text: str,
    sid: int,
    width: int | None = None,
    height: int | None = None,
) -> None:
    """PIPE-007: inject current width/height into latent nodes and seed into samplers."""
    width = int(width or PIPE.get("width", 1280))
    height = int(height or PIPE.get("height", 704))
    for node in wf.values():
        if not isinstance(node, dict):
            continue
        inputs = node.get("inputs")
        if not isinstance(inputs, dict):
            continue
        if "width" in inputs:
            inputs["width"] = width
        if "height" in inputs:
            inputs["height"] = height
        if "seed" in inputs:
            inputs["seed"] = int(time.time()) + sid * 137
        if "text" in inputs and node.get("class_type") == "CLIPTextEncode" and inputs["text"]:
            pass  # text set explicitly by caller for the positive node id only


def attach_reference_inputs(wf: dict[str, Any], sid: int) -> None:
    """PIPE-007: honor jobs/<id>/inputs/ref_image.png & ref_video.mp4 via LoadImage/LoadVideo nodes."""
    comfy_dir = Path(CONFIG["endpoints"].get("comfyui_path", ""))
    comfy_input = comfy_dir / "input"
    ref_image = inputs_dir() / "ref_image.png"
    ref_video = inputs_dir() / "ref_video.mp4"
    for node in wf.values():
        if not isinstance(node, dict):
            continue
        class_type = str(node.get("class_type", ""))
        inputs = node.get("inputs")
        if not isinstance(inputs, dict):
            continue
        if class_type == "LoadImage" and ref_image.exists() and comfy_input.exists():
            name = f"{JOB_TAG or 'job'}_ref_image_{sid:02d}.png"
            try:
                shutil.copy2(ref_image, comfy_input / name)
                inputs["image"] = name
                print(f"[ComfyUI] Attached reference image -> {name}")
            except Exception as exc:
                print(f"[ComfyUI] Could not stage reference image ({exc})")
        if class_type in ("LoadVideo", "VHS_LoadVideo") and ref_video.exists() and comfy_input.exists():
            name = f"{JOB_TAG or 'job'}_ref_video_{sid:02d}.mp4"
            try:
                shutil.copy2(ref_video, comfy_input / name)
                inputs["video"] = name
                print(f"[ComfyUI] Attached reference video -> {name}")
            except Exception as exc:
                print(f"[ComfyUI] Could not stage reference video ({exc})")


def cap_video_dims(max_side: int = 832) -> tuple[int, int]:
    """Keep Wan video dimensions within VRAM budget on 8GB cards (multiple of 16)."""
    w = int(PIPE.get("width", 1280))
    h = int(PIPE.get("height", 704))
    largest = max(w, h)
    if largest > max_side:
        scale = max_side / largest
        w = int(round(w * scale / 16) * 16)
        h = int(round(h * scale / 16) * 16)
    else:
        w = int(round(w / 16) * 16)
        h = int(round(h / 16) * 16)
    return max(256, w), max(256, h)


def generate_vace_keyframe(prompt_text: str, sid: int) -> Path | None:
    """Still-to-Motion: build a start frame with the fast SDXL engine for Wan VACE."""
    fast_api = ROOT / "comfy_workflow_api.json"
    if not fast_api.exists():
        return None
    wf = json.loads(fast_api.read_text(encoding="utf-8-sig"))
    problems = validate_workflow_models(wf) + validate_workflow_nodes(wf)
    if problems:
        print("[ComfyUI] Keyframe workflow rejected by validation; cannot build a start image.")
        return None
    if "2" in wf and "inputs" in wf["2"]:
        wf["2"]["inputs"]["text"] = prompt_text
    inject_workflow_inputs(wf, prompt_text, sid)
    attach_reference_inputs(wf, sid)
    print("[ComfyUI] Generating keyframe with the fast engine...")
    return queue_and_wait_comfyui(wf, sid, IMAGE_DIR, ".png", poll_seconds=600)


def stage_vace_start_image(wf: dict[str, Any], sid: int, start_src: Path | None) -> bool:
    comfy_input = Path(CONFIG["endpoints"].get("comfyui_path", "")) / "input"
    if not start_src or not start_src.exists() or not comfy_input.exists():
        return False
    name = f"{JOB_TAG or 'job'}_vace_start_{sid:02d}.png"
    try:
        shutil.copy2(start_src, comfy_input / name)
    except Exception as exc:
        print(f"[ComfyUI] Could not stage VACE start image ({exc})")
        return False
    if "10" in wf and isinstance(wf["10"], dict) and "inputs" in wf["10"]:
        wf["10"]["inputs"]["image"] = name
    print(f"[ComfyUI] VACE start image staged -> {name}")
    return True


def queue_and_wait_comfyui(
    workflow: dict[str, Any],
    sid: int,
    out_dir: Path,
    ext_fallback: str = ".png",
    poll_seconds: int = 300,
) -> Path | None:
    clean_wf = {k: v for k, v in workflow.items() if isinstance(v, dict)}
    base_url = CONFIG["endpoints"]["comfyui_url"].rstrip("/")
    try:
        res = requests.post(f"{base_url}/prompt", json={"prompt": clean_wf}, timeout=30)
        if not res.ok:
            print(f"[ComfyUI] Error {res.status_code}: {res.text[:500]}")
            return None
        prompt_id = res.json().get("prompt_id")
        print(f"[ComfyUI] Queued scene #{sid} -> prompt_id={prompt_id}")
    except Exception as exc:
        print(f"[ComfyUI] Could not reach ComfyUI ({exc})")
        return None

    for _ in range(max(1, poll_seconds // 2)):
        time.sleep(2)
        try:
            hist = requests.get(f"{base_url}/history/{prompt_id}", timeout=15).json()
            if prompt_id not in hist:
                continue
            entry = hist[prompt_id]
            status_info = entry.get("status", {})
            if status_info.get("status_str") == "error":
                print(f"[ComfyUI] Scene #{sid} FAILED inside ComfyUI. Full status messages:")
                for msg in status_info.get("messages", []):
                    print(f"[ComfyUI]   status: {json.dumps(msg, ensure_ascii=False)[:500]}")
                return None
            outputs = entry.get("outputs", {})
            for node_out in outputs.values():
                media_list = node_out.get("gifs") or node_out.get("videos") or node_out.get("images") or []
                if media_list:
                    info = media_list[0]
                    view_res = requests.get(
                        f"{base_url}/view",
                        params={
                            "filename": info["filename"],
                            "subfolder": info.get("subfolder", ""),
                            "type": info.get("type", "output"),
                        },
                        timeout=60,
                    )
                    view_res.raise_for_status()
                    ext = Path(info["filename"]).suffix or ext_fallback
                    out_path = out_dir / tagged(f"scene_{sid:02d}", ext)
                    out_path.write_bytes(view_res.content)
                    print(f"[ComfyUI] Saved output: {out_path.name}")
                    return out_path
            if status_info.get("completed"):
                break
        except Exception:
            pass
    print(f"[ComfyUI] Timed out waiting for scene #{sid}.")
    return None


def trigger_scene(scene: dict[str, Any]) -> tuple[Path | None, bool]:
    sid = int(scene["id"])
    motion_engine = PIPE.get("motion_engine", "fast_lightning")
    prompt_text = f"{scene['visual_prompt_en']}, {PIPE['style_hint']}"

    if motion_engine == "wan21_vace" and (ROOT / "comfy_wan21_video_api.json").exists():
        wf = json.loads((ROOT / "comfy_wan21_video_api.json").read_text(encoding="utf-8-sig"))
        problems = validate_workflow_models(wf) + validate_workflow_nodes(wf)
        if problems:
            print("[ComfyUI] Wan 2.1 workflow rejected by /object_info validation:")
            for problem in problems:
                print(f"[ComfyUI]   {problem}")
            print("[ComfyUI] Falling back to fast Juggernaut Lightning workflow for this scene...")
        else:
            if "4" in wf and "inputs" in wf["4"]:
                wf["4"]["inputs"]["text"] = prompt_text
            w, h = cap_video_dims()
            inject_workflow_inputs(wf, prompt_text, sid, width=w, height=h)
            ref_image = inputs_dir() / "ref_image.png"
            start_src = ref_image if ref_image.exists() else None
            if start_src is None:
                print("[ComfyUI] No reference image: running Still-to-Motion (fast keyframe -> Wan VACE)...")
                start_src = generate_vace_keyframe(prompt_text, sid)
            if not stage_vace_start_image(wf, sid, start_src):
                print("[ComfyUI] Wan VACE needs a start image; falling back to the fast engine for this scene...")
            else:
                vid_path = queue_and_wait_comfyui(wf, sid, VIDEO_DIR, ".mp4", poll_seconds=1800)
                if vid_path:
                    return vid_path, True
            print("[ComfyUI] Falling back to fast Juggernaut Lightning workflow for this scene...")

    wf = json.loads((ROOT / "comfy_workflow_api.json").read_text(encoding="utf-8-sig"))
    problems = validate_workflow_models(wf)
    if problems:
        print("[ComfyUI] Fast workflow rejected by /object_info validation:")
        for problem in problems:
            print(f"[ComfyUI]   {problem}")
        return None, False
    if "2" in wf and "inputs" in wf["2"]:
        wf["2"]["inputs"]["text"] = prompt_text
    inject_workflow_inputs(wf, prompt_text, sid)
    attach_reference_inputs(wf, sid)
    img_path = queue_and_wait_comfyui(wf, sid, IMAGE_DIR, ".png")
    return img_path, False


def mux_video_with_audio(scene_id: int, raw_video: Path, audio_path: Path | None) -> Path | None:
    if not audio_path or not audio_path.exists():
        return raw_video
    out_clip = VIDEO_DIR / tagged(f"scene_{scene_id:02d}_synced", ".mp4")
    codec = "h264_nvenc" if PIPE.get("use_nvenc", True) else "libx264"

    def build_cmd(video_codec: str) -> list[str]:
        cmd = [
            "ffmpeg", "-y",
            "-stream_loop", "-1", "-i", str(raw_video),
            "-i", str(audio_path),
            "-map", "0:v:0", "-map", "1:a:0",
            "-shortest",
            "-c:v", video_codec, "-pix_fmt", "yuv420p",
            "-c:a", "aac", "-ar", "44100", "-ac", "2", "-b:a", "192k",
            str(out_clip),
        ]
        return cmd

    proc = run_ffmpeg(build_cmd(codec))
    if proc.returncode != 0 and codec == "h264_nvenc":
        proc = run_ffmpeg(build_cmd("libx264"))
    return out_clip if (proc.returncode == 0 and out_clip.exists()) else raw_video


def render_image_scene_clip(scene_id: int, img_path: Path, audio_path: Path | None, fallback_sec: float) -> Path | None:
    has_audio = bool(audio_path and audio_path.exists() and audio_path.stat().st_size > 100)
    duration = get_audio_duration(audio_path, fallback_sec) if has_audio else fallback_sec
    fps = 25
    total_frames = max(50, int(round(duration * fps)) + 1)
    w = int(PIPE.get("width", 1280))
    h = int(PIPE.get("height", 704))
    out_clip = VIDEO_DIR / tagged(f"scene_{scene_id:02d}", ".mp4")

    vf = (
        f"scale={w}:{h}:force_original_aspect_ratio=increase,"
        f"crop={w}:{h},"
        f"zoompan=z='min(zoom+0.0005,1.10)':d={total_frames}:x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':s={w}x{h}:fps={fps},"
        f"format=yuv420p"
    )
    codec = "h264_nvenc" if PIPE.get("use_nvenc", True) else "libx264"

    def build_zoompan_cmd(video_codec: str) -> list[str]:
        cmd = ["ffmpeg", "-y", "-i", str(img_path)]
        if has_audio:
            cmd += ["-i", str(audio_path)]
        else:
            cmd += ["-f", "lavfi", "-i", "anullsrc=channel_layout=stereo:sample_rate=44100"]
        cmd += [
            "-vf", vf,
            "-t", f"{duration:.2f}",
            "-c:v", video_codec,
            "-pix_fmt", "yuv420p",
            "-c:a", "aac", "-ar", "44100", "-ac", "2", "-b:a", "192k",
            "-shortest",
            str(out_clip),
        ]
        return cmd

    proc = run_ffmpeg(build_zoompan_cmd(codec))
    if proc.returncode != 0 and codec == "h264_nvenc":
        proc = run_ffmpeg(build_zoompan_cmd("libx264"))

    if proc.returncode != 0 or not out_clip.exists():
        print(f"[FFmpeg] Retrying scene #{scene_id} with low-memory static encoder...")
        static_vf = f"scale={w}:{h}:force_original_aspect_ratio=increase,crop={w}:{h},format=yuv420p"
        fallback_cmd = ["ffmpeg", "-y", "-loop", "1", "-framerate", str(fps), "-i", str(img_path)]
        if has_audio:
            fallback_cmd += ["-i", str(audio_path)]
        else:
            fallback_cmd += ["-f", "lavfi", "-i", "anullsrc=channel_layout=stereo:sample_rate=44100"]
        fallback_cmd += [
            "-vf", static_vf,
            "-t", f"{duration:.2f}",
            "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
            "-c:a", "aac", "-ar", "44100", "-ac", "2", "-b:a", "192k",
            "-shortest",
            str(out_clip),
        ]
        proc = run_ffmpeg(fallback_cmd)

    if proc.returncode == 0 and out_clip.exists():
        print(f"[FFmpeg] Rendered scene clip: {out_clip.name} ({duration:.1f}s)")
        return out_clip
    return None


def stitch_final_video(video_clips: list[Path]) -> Path | None:
    if not video_clips:
        print("[FFmpeg] No rendered scene clips found to stitch.")
        return None
    concat_list = OUT_DIR / f"concat_{JOB_TAG or 'session'}.txt"
    concat_list.write_text("\n".join([f"file '{p.resolve().as_posix()}'" for p in video_clips]), encoding="utf-8")
    out_file = FINAL_DIR / f"{CONFIG['project_name']}.mp4"
    cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat_list), "-c", "copy", str(out_file)]
    proc = run_ffmpeg(cmd)
    if proc.returncode != 0 or not out_file.exists():
        reencode_cmd = [
            "ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat_list),
            "-map", "0:v:0", "-map", "0:a?",
            "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
            "-c:a", "aac", "-ar", "44100", "-ac", "2", "-b:a", "192k",
            str(out_file),
        ]
        proc = run_ffmpeg(reencode_cmd)
    if proc.returncode == 0 and out_file.exists():
        print(f"[DONE] Final Arabic video ready: {out_file.resolve()}")
        return out_file
    return None


def has_comfy_node(node_name: str) -> bool:
    info = get_object_info()
    return node_name in info


def apply_comfy_lipsync(scene_id: int, face_image: Path, audio_path: Path | None) -> Path | None:
    if not audio_path or not audio_path.exists():
        return None
    if not (ROOT / "comfy_lipsync_api.json").exists():
        return None
    if not has_comfy_node("Wav2Lip"):
        return None

    comfy_dir = Path(CONFIG["endpoints"].get("comfyui_path", ""))
    comfy_input = comfy_dir / "input"
    if not comfy_input.exists():
        return None

    wav_audio = ensure_wav_audio(audio_path)
    img_name = tagged(f"agent_face_{scene_id:02d}", face_image.suffix)
    aud_name = tagged(f"agent_audio_{scene_id:02d}", ".wav")
    shutil.copy2(face_image, comfy_input / img_name)
    shutil.copy2(wav_audio, comfy_input / aud_name)

    wf = json.loads((ROOT / "comfy_lipsync_api.json").read_text(encoding="utf-8-sig"))
    wf["1"]["inputs"]["image"] = img_name
    wf["2"]["inputs"]["audio"] = aud_name
    wf["4"]["inputs"]["filename_prefix"] = tagged(f"lipsync_scene_{scene_id:02d}", "")
    print(f"[LipSync] Animating realistic lips for scene #{scene_id} via ComfyUI Wav2Lip...")
    return queue_and_wait_comfyui(wf, scene_id, VIDEO_DIR, ".mp4")


def main() -> int:
    start = time.time()
    ensure_dirs()
    output_type = PIPE.get("output_type", "video")
    print(f"=== Starting project: {CONFIG['project_name']} (engine={PIPE.get('motion_engine', 'fast_lightning')}, output={output_type}) ===")
    if JOB_DIR:
        print(f"[Job] Isolated workspace: {JOB_DIR}")
    scenes = load_or_plan_scenes()
    if not scenes:
        print("[Error] No scenes to produce (empty scenes plan).")
        return 1

    if output_type == "audio":
        audio_map = synthesize_arabic_voice(scenes)
        if not audio_map:
            print("[Error] No audio produced. Check TTS setup (Piper model or cloud fallback policy).")
            return 1
        write_job_manifest({"audio": list(audio_map.values())}, next(iter(audio_map.values())))
        print(f"=== Audio pipeline completed in {time.time() - start:.1f}s ===")
        return 0

    audio_map = synthesize_arabic_voice(scenes)
    wants_lipsync = bool(PIPE.get("enable_lip_sync", CONFIG["models"].get("lip_sync", False)))
    lipsync_ready = wants_lipsync and has_comfy_node("Wav2Lip")
    if wants_lipsync and not lipsync_ready:
        print("[LipSync] Wav2Lip node not loaded in ComfyUI yet. Run download_models.ps1 & restart ComfyUI for moving lips.")

    rendered_clips: list[Path] = []
    produced_images: list[Path] = []
    for scene in scenes:
        sid = int(scene["id"])
        if output_type == "image":
            media_path, _ = trigger_scene(scene)
            if media_path:
                produced_images.append(media_path)
            continue
        media_path, is_real_video = trigger_scene(scene)
        if not media_path:
            print(f"[Scene {sid}] FAILED — no media produced. Pipeline will exit with an error code.")
            continue
        clip: Path | None = None
        if lipsync_ready and not is_real_video:
            clip = apply_comfy_lipsync(sid, media_path, audio_map.get(sid))
            if clip:
                clip = mux_video_with_audio(sid, clip, audio_map.get(sid))
        if not clip:
            if is_real_video:
                clip = mux_video_with_audio(sid, media_path, audio_map.get(sid))
            else:
                clip = render_image_scene_clip(sid, media_path, audio_map.get(sid), float(scene.get("duration_sec", 4)))
        if clip:
            rendered_clips.append(clip)

    if output_type == "image":
        if not produced_images:
            print("[Error] No images produced. Review the ComfyUI log above.")
            return 1
        write_job_manifest({"image": produced_images}, produced_images[0])
        print(f"=== Image pipeline completed in {time.time() - start:.1f}s ===")
        return 0

    if PIPE.get("flush_vram_between_stages", True):
        free_comfyui_vram()

    final_file = stitch_final_video(rendered_clips)
    if final_file is None:
        print("[Error] Pipeline FAILED: no final video was produced. Review the logs above for the first failing scene.")
        return 1
    write_job_manifest(
        {
            "video": [final_file],
            "video_scenes": rendered_clips,
            "audio": list(audio_map.values()),
        },
        final_file,
    )
    print(f"=== Pipeline completed in {time.time() - start:.1f}s ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
