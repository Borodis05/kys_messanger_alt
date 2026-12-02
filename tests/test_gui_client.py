import unittest

from client.gui_client import VisualChatClient


class VisualClientFormattingTest(unittest.TestCase):
    def test_message_uses_compact_timestamp(self) -> None:
        line = VisualChatClient._format_message(
            {
                "sent_at": "2026-12-02T14:35:00+00:00",
                "sender": "Boris",
                "text": "Привет",
            }
        )

        self.assertEqual(line, "[02.12 14:35] Boris: Привет")


if __name__ == "__main__":
    unittest.main()
