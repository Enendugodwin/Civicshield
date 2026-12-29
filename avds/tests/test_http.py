import json
import unittest
import urllib.error
import urllib.request
from collections import namedtuple

from avds.controller.server import ControllerServer
from avds.controller.service import ControllerService
from avds.controller.store import PolicyStore
from avds.models import AgentInfo, Heartbeat
from avds.signing import HmacSigner, build_envelope
from tests.fixtures import active_network_only, example_policy

HttpResult = namedtuple("HttpResult", "status body headers")

TOKEN = "unit-test-bearer-token-0123456789"

KEY = b"unit-test-http-key-material-00001"
KEYRING = {"http-key": KEY}
SIGNER = HmacSigner(KEY, "http-key")


def start_server(**kwargs):
    service = ControllerService(
        store=PolicyStore(kwargs.pop("keyring", KEYRING)), heartbeat_interval_s=5.0
    )
    server = ControllerServer(service, host="127.0.0.1", port=0, **kwargs)
    server.start()
    return server


def request(url, method="GET", body=None, raw=None, token=None, content_type="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode("utf-8") if body is not None else None)
    headers = {}
    if data is not None:
        headers["Content-Type"] = content_type
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            payload = response.read()
            return HttpResult(
                response.status, json.loads(payload) if payload else {}, dict(response.headers)
            )
    except urllib.error.HTTPError as exc:
        payload = exc.read()
        return HttpResult(exc.code, json.loads(payload) if payload else {}, dict(exc.headers))


def registration(agent_id="lab-ep-01", agent_type="endpoint"):
    return AgentInfo.build(
        agent_id=agent_id,
        agent_type=agent_type,
        hostname="host.lab",
        os_name="Windows Server 2022",
        agent_version="0.1.0",
        capabilities=["firewall_block", "service_disable"],
    ).to_dict()


def heartbeat_body(agent_id="lab-ep-01", seq=0, agent_type="endpoint", policy_version=None):
    return Heartbeat.build(
        agent_id=agent_id,
        agent_type=agent_type,
        hostname="host.lab",
        os_name="Windows Server 2022",
        agent_version="0.1.0",
        seq=seq,
        policy_version=policy_version,
    ).to_dict()


class ControllerHttpTests(unittest.TestCase):
    def setUp(self):
        self.server = start_server()
        self.url = self.server.url

    def tearDown(self):
        self.server.stop()

    def test_healthz_is_open(self):
        result = request(self.url + "/healthz")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.body, {"status": "ok"})

    def test_meta(self):
        result = request(self.url + "/v1/meta")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.body["schema_version"], "1.0")
        self.assertTrue(result.body["policy_ingest_enabled"])
        self.assertEqual(result.body["agents"], 0)
        self.assertIn("policy", result.body["schemas"])

    def test_root(self):
        result = request(self.url + "/")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.body["service"], "avds-controller")

    def test_register_and_list_agents(self):
        created = request(self.url + "/v1/agents", method="POST", body=registration())
        self.assertEqual(created.status, 201)
        self.assertTrue(created.body["registered"])
        self.assertEqual(created.body["heartbeat_interval_s"], 5.0)

        listed = request(self.url + "/v1/agents")
        self.assertEqual(listed.status, 200)
        self.assertEqual(listed.body["count"], 1)
        agent = listed.body["agents"][0]
        self.assertEqual(agent["agent_id"], "lab-ep-01")
        self.assertEqual(agent["status"], "online")
        self.assertEqual(agent["capabilities"], ["firewall_block", "service_disable"])

        single = request(self.url + "/v1/agents/lab-ep-01")
        self.assertEqual(single.status, 200)
        self.assertEqual(single.body["agent_type"], "endpoint")

    def test_register_rejects_unknown_field(self):
        body = registration()
        body["is_admin"] = True
        result = request(self.url + "/v1/agents", method="POST", body=body)
        self.assertEqual(result.status, 400)
        self.assertEqual(result.body["error"]["code"], "validation_error")

    def test_heartbeat_round_trip(self):
        request(self.url + "/v1/agents", method="POST", body=registration())
        ack = request(
            self.url + "/v1/agents/lab-ep-01/heartbeat",
            method="POST",
            body=heartbeat_body(seq=0),
        )
        self.assertEqual(ack.status, 200)
        self.assertEqual(ack.body["status"], "online")
        self.assertFalse(ack.body["duplicate"])
        self.assertEqual(ack.body["next_heartbeat_s"], 5.0)
        self.assertEqual(ack.body["current_policy_version"], "empty")
        self.assertTrue(ack.body["policy_update_available"])

        aligned = request(
            self.url + "/v1/agents/lab-ep-01/heartbeat",
            method="POST",
            body=heartbeat_body(seq=1, policy_version="empty"),
        )
        self.assertFalse(aligned.body["policy_update_available"])

    def test_heartbeat_for_unknown_agent(self):
        result = request(
            self.url + "/v1/agents/ghost/heartbeat", method="POST", body=heartbeat_body("ghost")
        )
        self.assertEqual(result.status, 404)
        self.assertEqual(result.body["error"]["code"], "not_found")

    def test_heartbeat_agent_id_mismatch(self):
        request(self.url + "/v1/agents", method="POST", body=registration())
        result = request(
            self.url + "/v1/agents/lab-ep-01/heartbeat",
            method="POST",
            body=heartbeat_body("other-agent"),
        )
        self.assertEqual(result.status, 400)

    def test_invalid_json(self):
        result = request(self.url + "/v1/agents", method="POST", raw=b"{not json")
        self.assertEqual(result.status, 400)
        self.assertIn("not valid JSON", result.body["error"]["message"])

    def test_empty_body(self):
        result = request(self.url + "/v1/agents", method="POST", raw=b"")
        self.assertEqual(result.status, 400)

    def test_unsupported_media_type(self):
        result = request(
            self.url + "/v1/agents",
            method="POST",
            raw=b'{"a":1}',
            content_type="text/plain",
        )
        self.assertEqual(result.status, 415)

    def test_unknown_route(self):
        result = request(self.url + "/v1/nope")
        self.assertEqual(result.status, 404)
        self.assertEqual(result.body["error"]["code"], "not_found")

    def test_wrong_method(self):
        result = request(self.url + "/v1/agents", method="PUT", raw=b"{}")
        self.assertEqual(result.status, 405)
        self.assertEqual(result.body["error"]["code"], "method_not_allowed")

    def test_signed_policy_ingest_and_readback(self):
        envelope = build_envelope(example_policy(), SIGNER)
        created = request(self.url + "/v1/policies", method="POST", body=envelope)
        self.assertEqual(created.status, 201)
        self.assertEqual(created.body["version"], 1)
        self.assertEqual(created.body["state"], "pending_approval")

        listed = request(self.url + "/v1/policies")
        self.assertEqual(listed.status, 200)
        self.assertEqual(len(listed.body["policies"]), 1)
        self.assertEqual(
            listed.body["policies"][0]["policy_id"], "cve-2025-59287-wsus-exposure"
        )

        single = request(self.url + "/v1/policies/cve-2025-59287-wsus-exposure")
        self.assertEqual(single.status, 200)
        self.assertEqual(single.body["policy_id"], "cve-2025-59287-wsus-exposure")

    def test_pending_policy_is_not_distributed(self):
        request(
            self.url + "/v1/policies",
            method="POST",
            body=build_envelope(example_policy(), SIGNER),
        )
        result = request(self.url + "/v1/policies?agent_type=network")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.body["policies"], [])
        self.assertEqual(result.body["policy_version"], "empty")

    def test_active_policy_is_distributed_to_matching_layer(self):
        request(
            self.url + "/v1/policies",
            method="POST",
            body=build_envelope(active_network_only(), SIGNER),
        )
        network = request(self.url + "/v1/policies?agent_type=network")
        self.assertEqual(len(network.body["policies"]), 1)
        self.assertTrue(network.body["policy_version"].startswith("bundle-"))
        endpoint = request(self.url + "/v1/policies?agent_type=endpoint")
        self.assertEqual(endpoint.body["policies"], [])

    def test_policy_ingest_rejects_bad_signature(self):
        envelope = build_envelope(example_policy(), SIGNER)
        envelope["payload"]["title"] = "Altered after signing"
        result = request(self.url + "/v1/policies", method="POST", body=envelope)
        self.assertEqual(result.status, 400)
        self.assertEqual(result.body["error"]["code"], "signature_error")

    def test_policy_ingest_without_keyring_is_unavailable(self):
        with start_server(keyring={}) as bare:
            result = request(
                bare.url + "/v1/policies",
                method="POST",
                body=build_envelope(example_policy(), SIGNER),
            )
            self.assertEqual(result.status, 503)
            self.assertEqual(result.body["error"]["code"], "unavailable")

    def test_invalid_agent_type_filter(self):
        result = request(self.url + "/v1/policies?agent_type=mainframe")
        self.assertEqual(result.status, 400)

    def test_schema_endpoint(self):
        result = request(self.url + "/v1/schemas/policy")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.body["properties"]["schema_version"]["const"], "1.0")
        missing = request(self.url + "/v1/schemas/nope")
        self.assertEqual(missing.status, 404)


class AuthTests(unittest.TestCase):
    def test_loopback_without_token_is_anonymous(self):
        with start_server() as server:
            self.assertEqual(request(server.url + "/v1/agents").status, 200)

    def test_token_is_required_when_configured(self):
        with start_server(auth_token=TOKEN) as server:
            anonymous = request(server.url + "/v1/agents")
            self.assertEqual(anonymous.status, 401)
            self.assertIn("WWW-Authenticate", anonymous.headers)

            wrong = request(server.url + "/v1/agents", token="x" * 32)
            self.assertEqual(wrong.status, 401)

            good = request(server.url + "/v1/agents", token=TOKEN)
            self.assertEqual(good.status, 200)

    def test_health_and_meta_stay_open_with_token(self):
        with start_server(auth_token=TOKEN) as server:
            self.assertEqual(request(server.url + "/healthz").status, 200)
            self.assertEqual(request(server.url + "/v1/meta").status, 200)

    def test_short_token_is_refused_at_construction(self):
        from avds.errors import ValidationError

        with self.assertRaises(ValidationError):
            ControllerServer(auth_token="short")


class LimitsTests(unittest.TestCase):
    def test_oversized_body_is_rejected(self):
        with start_server(max_body=512) as server:
            oversized = json.dumps({"agent_id": "x" * 2000}).encode("utf-8")
            result = request(server.url + "/v1/agents", method="POST", raw=oversized)
            self.assertEqual(result.status, 413)
            self.assertEqual(result.body["error"]["code"], "payload_too_large")


if __name__ == "__main__":
    unittest.main()
