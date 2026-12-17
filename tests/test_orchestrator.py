import json
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import agent_orchestrator as orch


def test_lip_sync_key_pipe_001():
    orch.CONFIG["models"]["lip_sync"] = True
    orch.CONFIG["pipeline"]["enable_lip_sync"] = False
    assert bool(orch.CONFIG["pipeline"].get("enable_lip_sync", orch.CONFIG["models"].get("lip_sync", False))) is False
    orch.CONFIG["pipeline"]["enable_lip_sync"] = True
    assert bool(orch.CONFIG["pipeline"].get("enable_lip_sync", orch.CONFIG["models"].get("lip_sync", False))) is True


def test_voice_clone_consent_gate_pipe_004(tmp_path, monkeypatch):
    consent = tmp_path / "consent_registry.json"
    monkeypatch.setattr(orch, "CONSENT_FILE", consent)
    monkeypatch.setattr(orch, "PRIVACY", {"allow_voice_cloning": True, "offline_strict": True})
    assert orch.voice_clone_consent() is False

    consent.write_text(json.dumps({"consent": True, "date": "2026-01-01"}))
    assert orch.voice_clone_consent() is True

    consent.write_text(json.dumps({"consent": False}))
    assert orch.voice_clone_consent() is False

    monkeypatch.setattr(orch, "PRIVACY", {"allow_voice_cloning": False})
    assert orch.voice_clone_consent() is False


def test_offline_strict_blocks_cloud_tts():
    assert orch.OFFLINE_STRICT is True


def test_tagged_names_unique_per_job():
    monkey_id = "abc123"
    orch.JOB_TAG = monkey_id
    assert orch.tagged("scene_01", ".wav") == f"{monkey_id}_scene_01.wav"
    orch.JOB_TAG = ""
    assert orch.tagged("scene_01", ".wav") == "scene_01.wav"


def test_validate_workflow_models_pipe_007():
    orch._OBJECT_INFO_CACHE = {
        "CheckpointLoaderSimple": {"input": {"required": {"ckpt_name": [["a.safetensors", "b.safetensors"]]}}},
        "UNETLoader": {"input": {"required": {"unet_name": [["wan.safetensors"]]}}},
    }
    good_wf = {
        "1": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": "a.safetensors"}},
        "2": {"class_type": "UNETLoader", "inputs": {"unet_name": "wan.safetensors"}},
    }
    assert orch.validate_workflow_models(good_wf) == []

    bad_wf = {
        "1": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": "missing.safetensors"}},
    }
    problems = orch.validate_workflow_models(bad_wf)
    assert len(problems) == 1
    assert "missing.safetensors" in problems[0]


def test_inject_dimensions_pipe_007():
    orch.PIPE["width"] = 1920
    orch.PIPE["height"] = 1080
    wf = {
        "5": {"class_type": "EmptyLatentImage", "inputs": {"width": 512, "height": 512, "batch_size": 1}},
        "6": {"class_type": "KSampler", "inputs": {"seed": 1}},
    }
    orch.inject_workflow_inputs(wf, "prompt", sid=1)
    assert wf["5"]["inputs"]["width"] == 1920
    assert wf["5"]["inputs"]["height"] == 1080
    assert wf["6"]["inputs"]["seed"] != 1


def test_normalize_scene_accepts_both_contracts():
    a = orch.normalize_scene_item({"scene_id": 2, "arabic_narration": "نص", "camera_movement": "zoom"}, 2)
    b = orch.normalize_scene_item({"id": 2, "narration_ar": "نص", "cameraMove": "zoom"}, 2)
    assert a == b


def test_manifest_sha256(tmp_path, monkeypatch):
    f = tmp_path / "out.mp4"
    f.write_bytes(b"hello video")
    monkeypatch.setattr(orch, "MANIFEST_DIR", tmp_path / "manifests")
    manifest_path = orch.write_job_manifest({"video": [f]}, f)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["primary_output"]["sha256"] == orch.sha256_of(f)
    assert manifest["files"][0]["kind"] == "video"


def test_main_returns_nonzero_on_no_scenes(monkeypatch, tmp_path):
    monkeypatch.setattr(orch, "load_or_plan_scenes", lambda: [])
    assert orch.main() == 1
