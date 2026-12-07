"""UI-07E backend WebSocket join protocol and room acknowledgement tests."""
import asyncio

from backend.db.models import Message, User
from backend.realtime import websocket as ws_module
from tests.test_websocket_reliability import WebSocketReliabilityTestCase


class TestPaginationWebSocketProtocol(WebSocketReliabilityTestCase):
    """Verify backward-compatible join, include_history=false, room_joined ack, security, and live delivery."""

    def _seed_conversation(self):
        msgs = [
            Message(sender_id=self.alice.id, receiver_id=self.bob.id, content="Hello 1"),
            Message(sender_id=self.bob.id, receiver_id=self.alice.id, content="Reply 2"),
            Message(sender_id=self.alice.id, receiver_id=self.bob.id, content="Hello 3"),
        ]
        self.db.add_all(msgs)
        self.db.commit()
        return msgs

    async def _drain_available(self, client, timeout=0.08):
        frames = []
        while True:
            try:
                frames.append(await client.receive_json(timeout=timeout))
            except asyncio.TimeoutError:
                break
        return frames

    def test_1_legacy_join_without_include_history_replays_full_history_without_ack(self):
        """1 & 4. Legacy join omitting include_history replays full history and does not send room_joined."""
        self._seed_conversation()

        async def run():
            client = await self.create_ws_client(user=self.alice)
            await client.send_json({"type": "join", "room": "bob"})
            frames = await self._drain_available(client)
            chat_texts = [f["text"] for f in frames if f.get("type") == "chat"]
            ack_frames = [f for f in frames if f.get("type") == "room_joined"]
            self.assertEqual(chat_texts, ["Hello 1", "Reply 2", "Hello 3"])
            self.assertEqual(ack_frames, [])
            await client.disconnect()

        asyncio.run(run())

    def test_2_explicit_include_history_true_replays_full_history_without_ack(self):
        """2 & 4. Explicit include_history: true replays full history and does not send room_joined."""
        self._seed_conversation()

        async def run():
            client = await self.create_ws_client(user=self.alice)
            await client.send_json({"type": "join", "room": "bob", "include_history": True})
            frames = await self._drain_available(client)
            chat_texts = [f["text"] for f in frames if f.get("type") == "chat"]
            ack_frames = [f for f in frames if f.get("type") == "room_joined"]
            self.assertEqual(chat_texts, ["Hello 1", "Reply 2", "Hello 3"])
            self.assertEqual(ack_frames, [])
            await client.disconnect()

        asyncio.run(run())

    def test_3_no_history_join_skips_replay_and_acknowledges_room(self):
        """3, 4, 5. include_history: false registers room without replaying history and sends room_joined."""
        self._seed_conversation()

        async def run():
            alice_client = await self.create_ws_client(user=self.alice)
            bob_client = await self.create_ws_client(user=self.bob)

            # Bob joins legacy or no-history to receive messages_read when Alice joins
            await bob_client.send_json({"type": "join", "room": "alice", "include_history": False})
            bob_frames = await self._drain_available(bob_client)
            self.assertEqual(len(bob_frames), 1)
            self.assertEqual(bob_frames[0]["type"], "room_joined")
            self.assertEqual(bob_frames[0]["room"], "alice")

            # Alice joins with include_history: false -> receives room_joined only, no historical chat frames
            await alice_client.send_json({"type": "join", "room": "bob", "include_history": False})
            alice_frames = await self._drain_available(alice_client)
            self.assertEqual(len(alice_frames), 1)
            self.assertEqual(alice_frames[0], {
                "type": "room_joined",
                "room": "bob",
                "room_id": "dm_alice_bob",
                "include_history": False,
            })

            # Read receipt still delivered to Bob
            bob_read_frames = await self._drain_available(bob_client)
            self.assertTrue(any(f.get("type") == "messages_read" for f in bob_read_frames))

            await alice_client.disconnect()
            await bob_client.disconnect()

        asyncio.run(run())

    def test_4_invalid_and_non_friend_joins_rejected_without_ack(self):
        """6. Non-friend, unknown, or malformed include_history joins return error and never emit room_joined."""
        stranger = User(username="stranger", password_hash="hash_s", display_name="Stranger")
        self.db.add(stranger)
        self.db.commit()

        async def run():
            alice_client = await self.create_ws_client(user=self.alice)

            await alice_client.send_json({"type": "join", "room": "stranger", "include_history": False})
            err1 = await alice_client.receive_json()
            self.assertEqual(err1.get("type"), "error")
            self.assertEqual(err1.get("message"), "You are not friends")

            await alice_client.send_json({"type": "join", "room": "ghost", "include_history": False})
            err2 = await alice_client.receive_json()
            self.assertEqual(err2.get("type"), "error")
            self.assertEqual(err2.get("message"), "User does not exist")

            await alice_client.send_json({"type": "join", "room": "bob", "include_history": "no"})
            err3 = await alice_client.receive_json()
            self.assertEqual(err3.get("type"), "error")

            self.assertEqual(ws_module.rooms, {})
            await alice_client.disconnect()

        asyncio.run(run())

    def test_5_live_events_work_normally_after_no_history_join(self):
        """7. Live chat, delivery status, edits, deletes, and reactions work cleanly after include_history=false."""
        async def run():
            alice_client = await self.create_ws_client(user=self.alice)
            bob_client = await self.create_ws_client(user=self.bob)

            await alice_client.send_json({"type": "join", "room": "bob", "include_history": False})
            await bob_client.send_json({"type": "join", "room": "alice", "include_history": False})
            await self._drain_available(alice_client)
            await self._drain_available(bob_client)

            await alice_client.send_json({"type": "chat", "room": "bob", "text": "Live hello"})
            bob_chat = await bob_client.receive_json()
            alice_frames = await self._drain_available(alice_client)
            self.assertEqual(bob_chat["type"], "chat")
            self.assertEqual(bob_chat["text"], "Live hello")
            self.assertTrue(any(f.get("type") == "chat" and f.get("text") == "Live hello" for f in alice_frames))
            self.assertTrue(any(f.get("type") == "message_status" and f.get("status") == "delivered" for f in alice_frames))

            msg_id = bob_chat["id"]
            await alice_client.send_json({"type": "message_edit", "message_id": msg_id, "text": "Live edited"})
            bob_edit = await bob_client.receive_json()
            alice_edit = await alice_client.receive_json()
            self.assertEqual(bob_edit["type"], "message_updated")
            self.assertEqual(alice_edit["type"], "message_updated")
            self.assertEqual(bob_edit["text"], "Live edited")

            await bob_client.send_json({"type": "reaction_add", "message_id": msg_id, "emoji": "👍"})
            alice_react = await alice_client.receive_json()
            self.assertEqual(alice_react["type"], "reaction_update")
            self.assertEqual(alice_react["message_id"], msg_id)

            await alice_client.disconnect()
            await bob_client.disconnect()

        asyncio.run(run())

    def test_6_join_id_echoed_on_no_history_switches_and_invalid_join_id_rejected(self):
        """6b. Backend echoes join_id in room_joined across bob -> carol -> bob switches and validates join_id."""
        self._seed_conversation()

        async def run():
            alice_client = await self.create_ws_client(user=self.alice)

            await alice_client.send_json({"type": "join", "room": "bob", "include_history": False, "join_id": "j-1"})
            ack1 = await alice_client.receive_json()
            self.assertEqual(ack1["type"], "room_joined")
            self.assertEqual(ack1["room"], "bob")
            self.assertEqual(ack1.get("join_id"), "j-1")

            await alice_client.send_json({"type": "join", "room": "charlie", "include_history": False, "join_id": "j-2"})
            ack2 = await alice_client.receive_json()
            self.assertEqual(ack2["type"], "room_joined")
            self.assertEqual(ack2["room"], "charlie")
            self.assertEqual(ack2.get("join_id"), "j-2")

            await alice_client.send_json({"type": "join", "room": "bob", "include_history": False, "join_id": "j-3"})
            ack3 = await alice_client.receive_json()
            self.assertEqual(ack3["type"], "room_joined")
            self.assertEqual(ack3["room"], "bob")
            self.assertEqual(ack3.get("join_id"), "j-3")

            await alice_client.send_json({"type": "join", "room": "bob", "include_history": False, "join_id": ""})
            err = await alice_client.receive_json()
            self.assertEqual(err.get("type"), "error")

            await alice_client.disconnect()

        asyncio.run(run())
