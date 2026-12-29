import unittest
from datetime import timedelta

from avds.controller.registry import STATUS_OFFLINE, STATUS_ONLINE, STATUS_STALE, Registry
from avds.errors import ConflictError, NotFoundError, ValidationError
from avds.models import AgentInfo, Heartbeat
from avds.timeutil import utcnow


class FakeClock:
    def __init__(self):
        self.now = utcnow()

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + timedelta(seconds=seconds)


def info(agent_id="lab-ep-01", agent_type="endpoint"):
    return AgentInfo.build(
        agent_id=agent_id,
        agent_type=agent_type,
        hostname="host.lab",
        os_name="Windows Server 2022",
        agent_version="0.1.0",
    )


def beat(agent_id="lab-ep-01", seq=0, agent_type="endpoint", policy_version=None):
    return Heartbeat.build(
        agent_id=agent_id,
        agent_type=agent_type,
        hostname="host.lab",
        os_name="Windows Server 2022",
        agent_version="0.1.0",
        seq=seq,
        sent_at=utcnow(),
        policy_version=policy_version,
    )


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.registry = Registry(stale_after_s=60, offline_after_s=180, clock=self.clock)

    def test_thresholds_must_ascend(self):
        with self.assertRaises(ValidationError):
            Registry(stale_after_s=60, offline_after_s=60)
        with self.assertRaises(ValidationError):
            Registry(stale_after_s=0, offline_after_s=10)

    def test_register_new_then_again(self):
        first = self.registry.register(info())
        self.assertTrue(first["registered"])
        self.assertEqual(first["agent_type"], "endpoint")
        second = self.registry.register(info())
        self.assertFalse(second["registered"])
        self.assertEqual(len(self.registry), 1)

    def test_reregistration_keeps_first_seen(self):
        self.registry.register(info())
        before = self.registry.get("lab-ep-01")["first_seen"]
        self.clock.advance(30)
        self.registry.register(info())
        after = self.registry.get("lab-ep-01")["first_seen"]
        self.assertEqual(before, after)

    def test_changing_agent_type_is_a_conflict(self):
        self.registry.register(info(agent_type="endpoint"))
        with self.assertRaises(ConflictError):
            self.registry.register(info(agent_type="network"))

    def test_heartbeat_before_registration_is_rejected(self):
        with self.assertRaises(NotFoundError):
            self.registry.heartbeat("ghost", beat("ghost"))

    def test_heartbeat_updates_state(self):
        self.registry.register(info())
        ack = self.registry.heartbeat("lab-ep-01", beat(seq=0, policy_version="bundle-1"))
        self.assertFalse(ack["duplicate"])
        self.assertEqual(ack["gap"], 0)
        self.assertEqual(ack["status"], STATUS_ONLINE)
        snapshot = self.registry.get("lab-ep-01")
        self.assertEqual(snapshot["last_seq"], 0)
        self.assertEqual(snapshot["heartbeats"], 1)
        self.assertEqual(snapshot["policy_version"], "bundle-1")
        self.assertEqual(snapshot["health"]["status"], "ok")

    def test_duplicate_heartbeat_does_not_advance(self):
        self.registry.register(info())
        self.registry.heartbeat("lab-ep-01", beat(seq=0))
        ack = self.registry.heartbeat("lab-ep-01", beat(seq=0, policy_version="stale"))
        self.assertTrue(ack["duplicate"])
        snapshot = self.registry.get("lab-ep-01")
        self.assertEqual(snapshot["heartbeats"], 1)
        self.assertIsNone(snapshot["policy_version"])

    def test_gap_is_reported(self):
        self.registry.register(info())
        self.registry.heartbeat("lab-ep-01", beat(seq=0))
        ack = self.registry.heartbeat("lab-ep-01", beat(seq=3))
        self.assertFalse(ack["duplicate"])
        self.assertEqual(ack["gap"], 2)

    def test_heartbeat_id_must_match_path(self):
        self.registry.register(info())
        with self.assertRaises(ValidationError):
            self.registry.heartbeat("lab-ep-01", beat("other-agent"))

    def test_status_degrades_over_time(self):
        self.registry.register(info())
        self.assertEqual(self.registry.get("lab-ep-01")["status"], STATUS_ONLINE)
        self.clock.advance(61)
        self.assertEqual(self.registry.get("lab-ep-01")["status"], STATUS_STALE)
        self.clock.advance(120)
        self.assertEqual(self.registry.get("lab-ep-01")["status"], STATUS_OFFLINE)

    def test_snapshot_is_sorted_and_complete(self):
        self.registry.register(info(agent_id="b-agent"))
        self.registry.register(info(agent_id="a-agent"))
        agents = self.registry.snapshot()
        self.assertEqual([a["agent_id"] for a in agents], ["a-agent", "b-agent"])
        self.assertEqual(
            set(agents[0]),
            {
                "agent_id",
                "agent_type",
                "hostname",
                "os",
                "agent_version",
                "capabilities",
                "labels",
                "status",
                "health",
                "policy_version",
                "last_seq",
                "heartbeats",
                "first_seen",
                "last_seen",
                "age_s",
            },
        )

    def test_unknown_agent_is_not_found(self):
        with self.assertRaises(NotFoundError):
            self.registry.get("nobody")


if __name__ == "__main__":
    unittest.main()
