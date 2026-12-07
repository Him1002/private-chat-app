"""Focused backend, API integration, and SQLite query-plan tests for UI-07C message history pagination."""
import base64
import json
import os
import re
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, event, func, inspect, text
from sqlalchemy.orm import sessionmaker

from backend.core.security import create_access_token
from backend.db.database import get_db
from backend.db.models import Message, User
from backend.services import chat_service, reaction_service
from backend.services.chat_service import BadRequestError, NotFoundError
from main import app
from tests.base import BaseTestCase
from tests.test_api_integration import IntegrationASGIClient


class PaginationTestBase(BaseTestCase):
    """Shared helper mixin for seeding messages and calling HTTP endpoints against isolated DB."""

    def setUp(self):
        super().setUp()
        self.client = IntegrationASGIClient(app)

        def _override_get_db():
            try:
                yield self.db
            finally:
                pass

        app.dependency_overrides[get_db] = _override_get_db
        self.addCleanup(app.dependency_overrides.pop, get_db, None)

    def auth_headers(self, username: str) -> dict:
        token = create_access_token({"sub": username}, timedelta(minutes=30))
        return {"Authorization": f"Bearer {token}"}

    def seed_messages(
        self,
        count: int,
        *,
        sender: User = None,
        receiver: User = None,
        base_time: datetime = None,
        step: timedelta = timedelta(seconds=1),
        alternate_directions: bool = True,
        prefix: str = "Msg",
    ) -> list[Message]:
        sender = sender or self.alice
        receiver = receiver or self.bob
        base_time = base_time or datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        created = []
        for idx in range(count):
            s = sender if (not alternate_directions or idx % 2 == 0) else receiver
            r = receiver if s.id == sender.id else sender
            msg = Message(
                sender_id=s.id,
                receiver_id=r.id,
                content=f"{prefix} {idx + 1}",
                timestamp=(base_time + step * idx).replace(tzinfo=None),
            )
            self.db.add(msg)
            created.append(msg)
        self.db.commit()
        for msg in created:
            self.db.refresh(msg)
        return created


class TestCursorEncodingAndValidation(unittest.TestCase):
    """Verify opaque cursor encoding, microsecond fidelity, timezone normalization, and validation."""

    def test_roundtrip_microsecond_precision_and_timezone_normalization(self):
        ts_naive = datetime(2026, 7, 15, 14, 30, 45, 123456)
        cursor = chat_service.encode_pagination_cursor(ts_naive, 42)
        decoded_ts, decoded_id = chat_service.decode_pagination_cursor(cursor)
        self.assertEqual(decoded_ts, ts_naive)
        self.assertIsNone(decoded_ts.tzinfo)
        self.assertEqual(decoded_id, 42)

        # Timezone-aware UTC+05:30 cursor normalizes cleanly to naive UTC
        ist = timezone(timedelta(hours=5, minutes=30))
        ts_aware = datetime(2026, 7, 15, 20, 0, 45, 654321, tzinfo=ist)
        aware_cursor = chat_service.encode_pagination_cursor(ts_aware, 99)
        dec_aware_ts, dec_aware_id = chat_service.decode_pagination_cursor(aware_cursor)
        self.assertEqual(dec_aware_ts, datetime(2026, 7, 15, 14, 30, 45, 654321))
        self.assertIsNone(dec_aware_ts.tzinfo)
        self.assertEqual(dec_aware_id, 99)

    def test_decode_rejects_malformed_cursors(self):
        def _b64(obj) -> str:
            raw = json.dumps(obj).encode("utf-8")
            return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

        invalid_cursors = [
            "",
            "   ",
            "not!valid@base64",
            base64.urlsafe_b64encode(b"not json").decode("ascii"),
            _b64(["2026-01-01T00:00:00", 1]),
            _b64({"ts": "2026-01-01T00:00:00"}),
            _b64({"id": 1}),
            _b64({"ts": "2026-01-01T00:00:00", "id": 1, "extra": True}),
            _b64({"ts": "2026-01-01T00:00:00", "id": True}),
            _b64({"ts": "2026-01-01T00:00:00", "id": False}),
            _b64({"ts": "2026-01-01T00:00:00", "id": 0}),
            _b64({"ts": "2026-01-01T00:00:00", "id": -5}),
            _b64({"ts": "2026-01-01T00:00:00", "id": "10"}),
            _b64({"ts": "2026-01-01", "id": 10}),
            _b64({"ts": "not-a-timestamp", "id": 10}),
            _b64({"ts": 123456, "id": 10}),
        ]
        for bad in invalid_cursors:
            with self.subTest(cursor=bad):
                with self.assertRaises(BadRequestError):
                    chat_service.decode_pagination_cursor(bad)


class TestPaginatedHistoryServiceAndAPI(PaginationTestBase):
    """Verify initial, before, after, around_id, since_id, serialization, auth, and legacy endpoints."""

    def test_empty_conversation_initial_and_since_id_zero(self):
        resp = self.client.get("/chat/history/charlie/paginated", headers=self.auth_headers("alice"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.json(),
            {
                "messages": [],
                "has_more": False,
                "next_cursor": None,
                "has_newer": False,
                "newer_cursor": None,
                "snapshot_since_id": 0,
                "next_since_id": None,
            },
        )

        # since_id=0 on empty conversation returns empty page cleanly
        since_resp = self.client.get(
            "/chat/history/charlie/paginated?since_id=0",
            headers=self.auth_headers("alice"),
        )
        self.assertEqual(since_resp.status_code, 200)
        self.assertEqual(since_resp.json()["messages"], [])
        self.assertFalse(since_resp.json()["has_newer"])
        self.assertIsNone(since_resp.json()["next_since_id"])

    def test_exact_50_messages_no_extra_page(self):
        msgs = self.seed_messages(50)
        resp = self.client.get("/chat/history/bob/paginated", headers=self.auth_headers("alice"))
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(len(data["messages"]), 50)
        self.assertEqual([m["id"] for m in data["messages"]], [m.id for m in msgs])
        self.assertFalse(data["has_more"])
        self.assertIsNone(data["next_cursor"])
        self.assertFalse(data["has_newer"])
        self.assertIsNone(data["newer_cursor"])
        self.assertEqual(data["snapshot_since_id"], msgs[-1].id)
        self.assertIsNone(data["next_since_id"])

    def test_51_messages_and_multi_page_before_partial_final_page(self):
        msgs = self.seed_messages(115)
        collected_ids = []

        # Initial page -> latest 50
        p1 = self.client.get("/chat/history/bob/paginated", headers=self.auth_headers("alice")).json()
        self.assertEqual(len(p1["messages"]), 50)
        self.assertTrue(p1["has_more"])
        self.assertIsNotNone(p1["next_cursor"])
        self.assertEqual(p1["snapshot_since_id"], msgs[-1].id)
        p1_ids = [m["id"] for m in p1["messages"]]
        self.assertEqual(p1_ids, [m.id for m in msgs[65:115]])

        # Page 2 -> middle 50
        p2 = self.client.get(
            f"/chat/history/bob/paginated?before={p1['next_cursor']}",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual(len(p2["messages"]), 50)
        self.assertTrue(p2["has_more"])
        self.assertIsNotNone(p2["next_cursor"])
        self.assertFalse(p2["has_newer"])
        self.assertIsNone(p2["newer_cursor"])
        self.assertIsNone(p2["snapshot_since_id"])
        p2_ids = [m["id"] for m in p2["messages"]]
        self.assertEqual(p2_ids, [m.id for m in msgs[15:65]])

        # Page 3 -> partial final 15
        p3 = self.client.get(
            f"/chat/history/bob/paginated?before={p2['next_cursor']}",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual(len(p3["messages"]), 15)
        self.assertFalse(p3["has_more"])
        self.assertIsNone(p3["next_cursor"])
        p3_ids = [m["id"] for m in p3["messages"]]
        self.assertEqual(p3_ids, [m.id for m in msgs[0:15]])

        collected_ids = p3_ids + p2_ids + p1_ids
        self.assertEqual(collected_ids, [m.id for m in msgs])

    def test_identical_timestamps_and_microsecond_precision_across_page_boundaries(self):
        same_ts = datetime(2026, 8, 1, 9, 0, 0, 123456)
        msgs = []
        # 5 identical timestamps + 2 differing by 1 microsecond
        for i in range(5):
            m = Message(
                sender_id=self.alice.id if i % 2 == 0 else self.bob.id,
                receiver_id=self.bob.id if i % 2 == 0 else self.alice.id,
                content=f"Same {i}",
                timestamp=same_ts,
            )
            self.db.add(m)
            msgs.append(m)
        m_micro_older = Message(
            sender_id=self.alice.id,
            receiver_id=self.bob.id,
            content="Minus 1us",
            timestamp=same_ts - timedelta(microseconds=1),
        )
        m_micro_newer = Message(
            sender_id=self.bob.id,
            receiver_id=self.alice.id,
            content="Plus 1us",
            timestamp=same_ts + timedelta(microseconds=1),
        )
        self.db.add_all([m_micro_older, m_micro_newer])
        self.db.commit()
        for m in msgs + [m_micro_older, m_micro_newer]:
            self.db.refresh(m)

        # Traverse backwards with limit=2 (splits inside identical timestamp run!)
        all_pages = []
        cursor = None
        while True:
            url = "/chat/history/bob/paginated?limit=2"
            if cursor:
                url += f"&before={cursor}"
            page = self.client.get(url, headers=self.auth_headers("alice")).json()
            all_pages.insert(0, [m["id"] for m in page["messages"]])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]

        flattened = [mid for p in all_pages for mid in p]
        expected = [m_micro_older.id] + [m.id for m in msgs] + [m_micro_newer.id]
        self.assertEqual(flattened, expected)

        # Verify legacy bare-list ordering uses deterministic (timestamp, id) tie-breaker
        legacy = self.client.get("/chat/history/bob", headers=self.auth_headers("alice")).json()
        self.assertEqual([m["id"] for m in legacy], expected)

    def test_after_mode_forward_traversal(self):
        msgs = self.seed_messages(10)
        start_cursor = chat_service.encode_pagination_cursor(msgs[2].timestamp, msgs[2].id)

        p1 = self.client.get(
            f"/chat/history/bob/paginated?after={start_cursor}&limit=4",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual([m["id"] for m in p1["messages"]], [m.id for m in msgs[3:7]])
        self.assertTrue(p1["has_newer"])
        self.assertIsNotNone(p1["newer_cursor"])
        self.assertFalse(p1["has_more"])
        self.assertIsNone(p1["next_cursor"])

        p2 = self.client.get(
            f"/chat/history/bob/paginated?after={p1['newer_cursor']}&limit=4",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual([m["id"] for m in p2["messages"]], [m.id for m in msgs[7:10]])
        self.assertFalse(p2["has_newer"])
        self.assertIsNone(p2["newer_cursor"])

    def test_around_id_balanced_and_edge_cases(self):
        msgs = self.seed_messages(25)

        # Balanced middle window (limit=7 -> 3 older + target + 3 newer)
        mid_resp = self.client.get(
            f"/chat/history/bob/paginated?around_id={msgs[12].id}&limit=7",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual([m["id"] for m in mid_resp["messages"]], [m.id for m in msgs[9:16]])
        self.assertTrue(mid_resp["has_more"])
        self.assertTrue(mid_resp["has_newer"])
        self.assertIsNotNone(mid_resp["next_cursor"])
        self.assertIsNotNone(mid_resp["newer_cursor"])

        # Near start (target = msgs[1], limit=7 -> 1 older + target + 3 newer)
        start_resp = self.client.get(
            f"/chat/history/bob/paginated?around_id={msgs[1].id}&limit=7",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual([m["id"] for m in start_resp["messages"]], [m.id for m in msgs[0:5]])
        self.assertFalse(start_resp["has_more"])
        self.assertIsNone(start_resp["next_cursor"])
        self.assertTrue(start_resp["has_newer"])
        self.assertIsNotNone(start_resp["newer_cursor"])

        # Near end (target = msgs[23], limit=7 -> 3 older + target + 1 newer)
        end_resp = self.client.get(
            f"/chat/history/bob/paginated?around_id={msgs[23].id}&limit=7",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual([m["id"] for m in end_resp["messages"]], [m.id for m in msgs[20:25]])
        self.assertTrue(end_resp["has_more"])
        self.assertFalse(end_resp["has_newer"])
        self.assertIsNone(end_resp["newer_cursor"])

        # limit=1 returns only target with both boundary flags accurate
        one_resp = self.client.get(
            f"/chat/history/bob/paginated?around_id={msgs[12].id}&limit=1",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual([m["id"] for m in one_resp["messages"]], [msgs[12].id])
        self.assertTrue(one_resp["has_more"])
        self.assertTrue(one_resp["has_newer"])

        # Cross-conversation target rejected with 404
        charlie_msg = self.seed_messages(1, sender=self.alice, receiver=self.charlie)[0]
        cross_resp = self.client.get(
            f"/chat/history/bob/paginated?around_id={charlie_msg.id}",
            headers=self.auth_headers("alice"),
        )
        self.assertEqual(cross_resp.status_code, 404)

        missing_resp = self.client.get(
            "/chat/history/bob/paginated?around_id=999999",
            headers=self.auth_headers("alice"),
        )
        self.assertEqual(missing_resp.status_code, 404)

    def test_snapshot_since_id_includes_backdated_high_id_message(self):
        # 60 newer messages (IDs ~1..60)
        newer = self.seed_messages(
            60,
            base_time=datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc),
            prefix="New",
        )
        # 1 backdated/imported message with higher insertion ID (61) but older timestamp
        backdated = Message(
            sender_id=self.bob.id,
            receiver_id=self.alice.id,
            content="Imported legacy message",
            timestamp=datetime(2025, 1, 1, 0, 0, 0),
        )
        self.db.add(backdated)
        self.db.commit()
        self.db.refresh(backdated)

        data = self.client.get(
            "/chat/history/bob/paginated?limit=50",
            headers=self.auth_headers("alice"),
        ).json()
        returned_ids = [m["id"] for m in data["messages"]]
        self.assertNotIn(backdated.id, returned_ids)
        self.assertEqual(returned_ids, [m.id for m in newer[10:60]])
        self.assertEqual(data["snapshot_since_id"], backdated.id)

        # since_id=0 returns all 61 messages chronologically
        all_since_zero = self.client.get(
            "/chat/history/bob/paginated?since_id=0&limit=100",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual(len(all_since_zero["messages"]), 61)
        self.assertEqual(all_since_zero["messages"][0]["id"], backdated.id)
        self.assertEqual(all_since_zero["next_since_id"], backdated.id)

    def test_validation_errors_and_authorization_boundaries(self):
        msgs = self.seed_messages(3)
        c = chat_service.encode_pagination_cursor(msgs[1].timestamp, msgs[1].id)

        # Conflicting modes -> 400
        for query in (
            f"before={c}&after={c}",
            f"before={c}&around_id={msgs[0].id}",
            f"after={c}&since_id=1",
            f"around_id={msgs[0].id}&since_id=1",
        ):
            resp = self.client.get(
                f"/chat/history/bob/paginated?{query}",
                headers=self.auth_headers("alice"),
            )
            self.assertEqual(resp.status_code, 400, f"Expected 400 for {query}")

        # Invalid limit / around_id / since_id -> 422
        for query in ("limit=0", "limit=101", "limit=-1", "around_id=0", "since_id=-1"):
            resp = self.client.get(
                f"/chat/history/bob/paginated?{query}",
                headers=self.auth_headers("alice"),
            )
            self.assertEqual(resp.status_code, 422, f"Expected 422 for {query}")

        # Malformed cursor -> 400
        bad_cursor_resp = self.client.get(
            "/chat/history/bob/paginated?before=invalid_cursor_token",
            headers=self.auth_headers("alice"),
        )
        self.assertEqual(bad_cursor_resp.status_code, 400)

        # Unauthenticated -> 401/403
        unauth = self.client.get("/chat/history/bob/paginated")
        self.assertIn(unauth.status_code, (401, 403))

        # Non-friend -> 404 (bob and charlie are not friends)
        non_friend = self.client.get(
            "/chat/history/charlie/paginated",
            headers=self.auth_headers("bob"),
        )
        self.assertEqual(non_friend.status_code, 404)

        # Unknown user -> 404
        unknown = self.client.get(
            "/chat/history/nobody_exists/paginated",
            headers=self.auth_headers("alice"),
        )
        self.assertEqual(unknown.status_code, 404)

    def test_serialization_deleted_edited_reply_reactions_read_only_and_eager_reply_load(self):
        # Alice sends parent, edits it; Bob reacts; Alice sends deleted msg; Bob replies to parent
        parent = chat_service.create_message(self.db, self.alice, self.bob, "Original", None)
        chat_service.edit_message(self.db, self.alice, parent.id, "Edited parent")
        reaction_service.add_reaction(self.db, self.bob, parent.id, "👍")

        deleted_msg = chat_service.create_message(self.db, self.alice, self.bob, "Secret", None)
        chat_service.delete_message(self.db, self.alice, deleted_msg.id)

        reply = chat_service.create_message(
            self.db,
            self.bob,
            self.alice,
            "Reply body",
            None,
            reply_to_message_id=parent.id,
        )

        # Also verify reply_to eager loading does not issue N+1 SQL statements for multiple replies
        for i in range(10):
            chat_service.create_message(
                self.db,
                self.alice,
                self.bob,
                f"Reply {i}",
                None,
                reply_to_message_id=parent.id,
            )

        query_count = 0

        def _count_queries(conn, cursor, statement, parameters, context, executemany):
            nonlocal query_count
            if statement.lstrip().upper().startswith("SELECT"):
                query_count += 1

        event.listen(self.engine, "before_cursor_execute", _count_queries)
        try:
            resp = self.client.get(
                "/chat/history/alice/paginated?limit=50",
                headers=self.auth_headers("bob"),
            )
        finally:
            event.remove(self.engine, "before_cursor_execute", _count_queries)

        self.assertEqual(resp.status_code, 200)
        # Constant query count (user + friend check + max_id x2 + union + orm fetch + reactions + reaction users <= 10, NOT 11+ N+1)
        self.assertLessEqual(query_count, 10)

        items = resp.json()["messages"]
        self.assertEqual(len(items), 13)
        by_id = {m["id"]: m for m in items}

        self.assertEqual(by_id[parent.id]["content"], "Edited parent")
        self.assertIsNotNone(by_id[parent.id]["edited_at"])
        self.assertEqual(by_id[parent.id]["reactions"][0]["emoji"], "👍")

        self.assertTrue(by_id[deleted_msg.id]["is_deleted"])
        self.assertEqual(by_id[deleted_msg.id]["content"], "This message was deleted")

        self.assertEqual(by_id[reply.id]["reply_to"]["id"], parent.id)
        self.assertEqual(by_id[reply.id]["reply_to"]["content"], "Edited parent")

        # Read-only guarantee: Bob retrieving paginated history must NOT mark Alice's messages read
        self.db.expire_all()
        db_parent = self.db.query(Message).filter(Message.id == parent.id).first()
        self.assertFalse(db_parent.is_read)

        # Legacy endpoints still return bare JSON list
        for legacy_path in (
            "/chat/history/bob",
            "/messages/bob",
            "/chat/bob",
        ):
            leg = self.client.get(legacy_path, headers=self.auth_headers("alice"))
            self.assertEqual(leg.status_code, 200)
            self.assertIsInstance(leg.json(), list)
            self.assertEqual(len(leg.json()), 13)


class TestMandatorySinceIdRegression(PaginationTestBase):
    """Mandatory next_since_id regression suite (Tests A-E from UI-07B/UI-07C)."""

    def _seed_with_ids(self, start_id: int, count: int, **kwargs) -> list[Message]:
        base_time = kwargs.get("base_time", datetime(2026, 9, 1, 10, 0, 0, tzinfo=timezone.utc))
        created = []
        for offset in range(count):
            msg_id = start_id + offset
            msg = Message(
                id=msg_id,
                sender_id=self.alice.id if offset % 2 == 0 else self.bob.id,
                receiver_id=self.bob.id if offset % 2 == 0 else self.alice.id,
                content=f"M{msg_id}",
                timestamp=(base_time + timedelta(seconds=offset)).replace(tzinfo=None),
            )
            self.db.add(msg)
            created.append(msg)
        self.db.commit()
        return created

    def test_a_full_page_with_lookahead_row(self):
        """Test A: 51 eligible rows (IDs 101-151) with limit=50 returns 101-150, has_newer=True, next_since_id=150."""
        self._seed_with_ids(100, 52)  # IDs 100..151; eligible after since_id=100 are 101..151
        resp = self.client.get(
            "/chat/history/bob/paginated?since_id=100&limit=50",
            headers=self.auth_headers("alice"),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        ids = [m["id"] for m in data["messages"]]
        self.assertEqual(len(ids), 50)
        self.assertEqual(ids, list(range(101, 151)))
        self.assertNotIn(151, ids)
        self.assertTrue(data["has_newer"])
        self.assertEqual(data["next_since_id"], 150)

    def test_b_next_page_continuity(self):
        """Test B: Using page 1's next_since_id=150 returns ID 151 with zero skipped or duplicated messages."""
        self._seed_with_ids(100, 52)
        p1 = self.client.get(
            "/chat/history/bob/paginated?since_id=100&limit=50",
            headers=self.auth_headers("alice"),
        ).json()
        p2 = self.client.get(
            f"/chat/history/bob/paginated?since_id={p1['next_since_id']}&limit=50",
            headers=self.auth_headers("alice"),
        ).json()
        p1_ids = [m["id"] for m in p1["messages"]]
        p2_ids = [m["id"] for m in p2["messages"]]
        self.assertEqual(p2_ids, [151])
        self.assertFalse(p2["has_newer"])
        self.assertEqual(p2["next_since_id"], 151)
        self.assertEqual(p1_ids + p2_ids, list(range(101, 152)))

    def test_c_partial_final_page(self):
        """Test C: 12 eligible messages after watermark returns all 12, has_newer=False, next_since_id=highest ID."""
        self._seed_with_ids(100, 13)  # ID 100 + IDs 101..112
        data = self.client.get(
            "/chat/history/bob/paginated?since_id=100&limit=50",
            headers=self.auth_headers("alice"),
        ).json()
        ids = [m["id"] for m in data["messages"]]
        self.assertEqual(ids, list(range(101, 113)))
        self.assertFalse(data["has_newer"])
        self.assertEqual(data["next_since_id"], 112)

    def test_d_empty_page(self):
        """Test D: No eligible messages after watermark returns empty list, has_newer=False, next_since_id=None."""
        self._seed_with_ids(100, 1)
        data = self.client.get(
            "/chat/history/bob/paginated?since_id=100&limit=50",
            headers=self.auth_headers("alice"),
        ).json()
        self.assertEqual(data["messages"], [])
        self.assertFalse(data["has_newer"])
        self.assertIsNone(data["next_since_id"])

    def test_e_display_order_independence(self):
        """Test E: ID 102 @ 10:00, ID 103 @ 09:59, look-ahead 104, limit=2 -> display [103, 102], next_since_id=103."""
        self.db.add_all([
            Message(id=101, sender_id=self.alice.id, receiver_id=self.bob.id, content="Base", timestamp=datetime(2026, 9, 1, 9, 50, 0)),
            Message(id=102, sender_id=self.alice.id, receiver_id=self.bob.id, content="Second display", timestamp=datetime(2026, 9, 1, 10, 0, 0)),
            Message(id=103, sender_id=self.bob.id, receiver_id=self.alice.id, content="First display", timestamp=datetime(2026, 9, 1, 9, 59, 0)),
            Message(id=104, sender_id=self.alice.id, receiver_id=self.bob.id, content="Lookahead", timestamp=datetime(2026, 9, 1, 10, 1, 0)),
        ])
        self.db.commit()

        data = self.client.get(
            "/chat/history/bob/paginated?since_id=101&limit=2",
            headers=self.auth_headers("alice"),
        ).json()
        ids = [m["id"] for m in data["messages"]]
        self.assertEqual(ids, [103, 102])
        self.assertNotIn(104, ids)
        self.assertTrue(data["has_newer"])
        self.assertEqual(data["next_since_id"], 103)


class TestSQLiteSnapshotConsistency(unittest.TestCase):
    """Verify initial page and snapshot_since_id execute inside one consistent SQLite read snapshot."""

    def test_initial_page_and_snapshot_since_id_share_consistent_wal_snapshot(self):
        tf = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tf.close()
        db_path = tf.name
        e1 = e2 = None
        try:
            e1 = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
            e2 = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
            with e1.begin() as conn:
                conn.exec_driver_sql("PRAGMA journal_mode=WAL")
            from backend.db.database import Base
            Base.metadata.create_all(e1)

            S1 = sessionmaker(autocommit=False, autoflush=False, bind=e1)
            S2 = sessionmaker(autocommit=False, autoflush=False, bind=e2)
            db1 = S1()
            db2 = S2()

            u1 = User(username="u1", password_hash="h1")
            u2 = User(username="u2", password_hash="h2")
            db1.add_all([u1, u2])
            db1.commit()
            db1.refresh(u1)
            db1.refresh(u2)
            from backend.db.models import Friend
            db1.add_all([
                Friend(user_id=u1.id, friend_id=u2.id, status="accepted"),
                Friend(user_id=u2.id, friend_id=u1.id, status="accepted"),
            ])
            m1 = Message(sender_id=u1.id, receiver_id=u2.id, content="Initial", timestamp=datetime(2026, 1, 1, 12, 0, 0))
            db1.add(m1)
            db1.commit()
            db1.refresh(m1)

            # Intercept right after _get_conversation_max_id inside _load_initial_snapshot
            # and commit a concurrent message on e2 before the page query runs.
            original_max_fn = chat_service._get_conversation_max_id
            injected = False

            def _interleaved_max_id(session, uid, fid):
                nonlocal injected
                val = original_max_fn(session, uid, fid)
                if not injected:
                    injected = True
                    db2.add(Message(sender_id=u2.id, receiver_id=u1.id, content="Concurrent", timestamp=datetime(2026, 1, 1, 12, 0, 1)))
                    db2.commit()
                return val

            chat_service._get_conversation_max_id = _interleaved_max_id
            try:
                res = chat_service.get_chat_history_paginated(db1, u1, "u2", limit=50)
            finally:
                chat_service._get_conversation_max_id = original_max_fn

            # Because _with_sqlite_read_snapshot holds a consistent DEFERRED snapshot,
            # neither snapshot_since_id nor messages saw the concurrent commit yet:
            self.assertEqual(res["snapshot_since_id"], m1.id)
            self.assertEqual([m["id"] for m in res["messages"]], [m1.id])

            # And catch-up from snapshot_since_id immediately recovers the concurrent message:
            catchup = chat_service.get_chat_history_paginated(db1, u1, "u2", since_id=res["snapshot_since_id"])
            self.assertEqual(len(catchup["messages"]), 1)
            self.assertEqual(catchup["messages"][0]["content"], "Concurrent")

            db1.close()
            db2.close()
        finally:
            if e1 is not None:
                e1.dispose()
            if e2 is not None:
                e2.dispose()
            for ext in ("", "-wal", "-shm"):
                if os.path.exists(db_path + ext):
                    os.unlink(db_path + ext)


class TestPortableSQLiteQueryPlans(BaseTestCase):
    """Portable query-plan validation covering all 7 pagination & snapshot query categories."""

    def _explain(self, stmt) -> list[str]:
        compiled = str(stmt.compile(self.engine, compile_kwargs={"literal_binds": True}))
        with self.engine.connect() as conn:
            rows = conn.exec_driver_sql(f"EXPLAIN QUERY PLAN {compiled}").fetchall()
        return [str(row[-1]) for row in rows]

    def _assert_efficient_indexed_plan(self, details: list[str], expected_index: str, label: str):
        joined = " | ".join(details)
        self.assertTrue(
            any(re.search(rf"USING\s+(COVERING\s+)?INDEX\s+{re.escape(expected_index)}\b", d, re.IGNORECASE) for d in details),
            f"[{label}] Expected index '{expected_index}' in query plan, got: {joined}",
        )
        self.assertFalse(
            any(re.search(r"\bSCAN\s+(TABLE\s+)?messages\b", d, re.IGNORECASE) for d in details),
            f"[{label}] Unexpected full table scan of messages: {joined}",
        )
        self.assertFalse(
            any("USE TEMP B-TREE FOR ORDER BY" in d.upper() for d in details),
            f"[{label}] Unexpected temporary B-tree sort: {joined}",
        )

    def test_required_indexes_and_columns_exist(self):
        inspector = inspect(self.engine)
        indexes = {idx["name"]: idx["column_names"] for idx in inspector.get_indexes("messages")}
        self.assertEqual(
            indexes.get("ix_messages_sender_receiver_ts_id"),
            ["sender_id", "receiver_id", "timestamp", "id"],
        )
        self.assertEqual(
            indexes.get("ix_messages_sender_receiver_id"),
            ["sender_id", "receiver_id", "id"],
        )

    def test_all_seven_query_categories_use_composite_indexes_without_scan_or_temp_sort(self):
        cursor = (datetime(2026, 6, 1, 12, 0, 0), 100)
        u, f = self.alice.id, self.bob.id

        # 1. Initial page query (both directions via UNION ALL)
        stmt_initial = chat_service._build_timeline_union_stmt(u, f, 51, cursor=None, direction="desc")
        self._assert_efficient_indexed_plan(self._explain(stmt_initial), "ix_messages_sender_receiver_ts_id", "initial")

        # 2. Older `before` query (both directions)
        stmt_before = chat_service._build_timeline_union_stmt(u, f, 51, cursor=cursor, direction="desc")
        self._assert_efficient_indexed_plan(self._explain(stmt_before), "ix_messages_sender_receiver_ts_id", "before")

        # 3. Newer `after` query (both directions)
        stmt_after = chat_service._build_timeline_union_stmt(u, f, 51, cursor=cursor, direction="asc")
        self._assert_efficient_indexed_plan(self._explain(stmt_after), "ix_messages_sender_receiver_ts_id", "after")

        # 4. Older half of `around_id` (both directions)
        stmt_around_older = chat_service._build_timeline_union_stmt(u, f, 26, cursor=cursor, direction="desc")
        self._assert_efficient_indexed_plan(self._explain(stmt_around_older), "ix_messages_sender_receiver_ts_id", "around_older")

        # 5. Newer half of `around_id` (both directions)
        stmt_around_newer = chat_service._build_timeline_union_stmt(u, f, 26, cursor=cursor, direction="asc")
        self._assert_efficient_indexed_plan(self._explain(stmt_around_newer), "ix_messages_sender_receiver_ts_id", "around_newer")

        # 6. `since_id` catch-up query (both directions)
        stmt_since = chat_service._build_since_id_union_stmt(u, f, 100, 51)
        self._assert_efficient_indexed_plan(self._explain(stmt_since), "ix_messages_sender_receiver_id", "since_id")

        # 7. Both `MAX(id)` queries used by `snapshot_since_id`
        from sqlalchemy import select
        max_dir1 = select(func.max(Message.id)).where(Message.sender_id == u, Message.receiver_id == f)
        max_dir2 = select(func.max(Message.id)).where(Message.sender_id == f, Message.receiver_id == u)
        self._assert_efficient_indexed_plan(self._explain(max_dir1), "ix_messages_sender_receiver_id", "snapshot_max_dir1")
        self._assert_efficient_indexed_plan(self._explain(max_dir2), "ix_messages_sender_receiver_id", "snapshot_max_dir2")


if __name__ == "__main__":
    unittest.main()
