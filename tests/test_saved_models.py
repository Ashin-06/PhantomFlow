"""The saved models with the versions in requirements.txt. Needs the full ML stack."""
import time

import pytest

for _mod in ("numpy", "torch", "shap", "sklearn", "xgboost", "kafka"):
    pytest.importorskip(_mod)

import numpy as np

from features.extractor import FeatureExtractor
from models.ensemble import PhantomFlowEnsemble


@pytest.fixture(scope="module")
def predict():
    ensemble = PhantomFlowEnsemble()
    ensemble.load_models()

    def run(**flow):
        iats, sizes = [0.0, 10.0, 20.0], [60, 60, 60]
        record = {"src_ip": "10.0.0.1", "dst_ip": "198.51.100.1", "dst_port": 443, "proto": 6, "duration_s": 0.1,
                  "orig_pkts": 1, "resp_pkts": 0, "orig_bytes": 60, "resp_bytes": 0, "timestamp": time.time(), **flow}
        features = FeatureExtractor(redis_client=None).build_feature_vector(record, iats, sizes)
        return ensemble.predict(features, np.column_stack([iats, sizes, [0] * 3, [0] * 3]).astype("float32"), flow_history=[])
    run.ensemble = ensemble
    return run


def test_an_unanswered_packet_is_not_a_threat(predict):
    assert predict()["threat_type"] == "clean"


def test_a_tunnel_query_is_found(predict):
    query = "65s7myc3q26iroyr374bkwz3yyz2n5jm2pzpag3u9xk4q.t.example.com"
    assert predict(dst_port=53, proto=17, dns_query=query, resp_bytes=200)["threat_type"] == "dns_tunnel"


def test_models_are_loaded_once(predict, monkeypatch):
    import joblib
    monkeypatch.setattr(joblib, "load", lambda *a, **k: pytest.fail("a model file was read again"))
    predict()
