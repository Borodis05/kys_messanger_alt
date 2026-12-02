import argparse
import asyncio
import queue
import ssl
import threading
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from typing import Any, Dict, Optional

from shared.protocol import MAX_PACKET_SIZE, new_request_id, read_packet, write_packet
from shared.runtime import runtime_path
from shared.tls import TLSConfigurationError, create_client_tls_context


class NetworkWorker:
    def __init__(self, events: "queue.Queue[tuple[str, Any]]") -> None:
        self.events = events
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.commands: Optional[asyncio.Queue] = None
        self.thread: Optional[threading.Thread] = None

    def start(
        self,
        host: str,
        port: int,
        action: str,
        username: str,
        password: str,
        cafile: str,
    ) -> None:
        self.thread = threading.Thread(
            target=lambda: asyncio.run(
                self._run(host, port, action, username, password, cafile)
            ),
            daemon=True,
        )
        self.thread.start()

    def send(self, packet: Dict[str, Any]) -> None:
        if self.loop is not None and self.commands is not None:
            self.loop.call_soon_threadsafe(self.commands.put_nowait, packet)

    def stop(self) -> None:
        if self.loop is not None and self.commands is not None:
            self.loop.call_soon_threadsafe(self.commands.put_nowait, None)

    async def _authenticate(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        action: str,
        username: str,
        password: str,
    ) -> str:
        username_request = new_request_id()
        await write_packet(
            writer,
            {
                "type": "auth_username",
                "action": action,
                "request_id": username_request,
                "username": username,
            },
        )
        response = await read_packet(reader)
        if response is None:
            raise ConnectionError("Сервер закрыл соединение.")
        if response.get("type") == "error":
            raise ValueError(str(response.get("message", "Ошибка имени.")))

        accepted_name = str(response.get("username", username))
        password_request = new_request_id()
        await write_packet(
            writer,
            {
                "type": "auth_password",
                "request_id": password_request,
                "password": password,
            },
        )
        response = await read_packet(reader)
        if response is None:
            raise ConnectionError("Сервер закрыл соединение.")
        if response.get("type") == "error":
            raise ValueError(str(response.get("message", "Ошибка пароля.")))
        if response.get("ok") is not True:
            raise ValueError("Сервер отклонил авторизацию.")
        return str(response.get("username", accepted_name))

    async def _run(
        self,
        host: str,
        port: int,
        action: str,
        username: str,
        password: str,
        cafile: str,
    ) -> None:
        self.loop = asyncio.get_running_loop()
        self.commands = asyncio.Queue()
        writer: Optional[asyncio.StreamWriter] = None
        try:
            tls_context = create_client_tls_context(cafile)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host,
                    port,
                    limit=MAX_PACKET_SIZE + 1,
                    ssl=tls_context,
                    server_hostname=host,
                    ssl_handshake_timeout=10,
                ),
                timeout=10,
            )
            authenticated_name = await self._authenticate(
                reader, writer, action, username, password
            )
            self.events.put(("connected", authenticated_name))

            async def receive() -> None:
                while True:
                    packet = await read_packet(reader)
                    if packet is None:
                        raise ConnectionError("Соединение с сервером закрыто.")
                    self.events.put(("packet", packet))

            async def transmit() -> None:
                while True:
                    packet = await self.commands.get()
                    if packet is None:
                        return
                    await write_packet(writer, packet)

            receiver = asyncio.create_task(receive())
            transmitter = asyncio.create_task(transmit())
            done, pending = await asyncio.wait(
                {receiver, transmitter}, return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exception = task.exception()
                if exception is not None:
                    raise exception
        except TLSConfigurationError as error:
            self.events.put(("error", f"Ошибка TLS: {error}"))
        except ssl.SSLCertVerificationError as error:
            self.events.put(("error", f"Сертификат сервера не прошёл проверку: {error}"))
        except (ValueError, ConnectionError, OSError, TimeoutError) as error:
            self.events.put(("error", str(error)))
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except (ConnectionError, OSError):
                    pass
            self.events.put(("disconnected", None))


class VisualChatClient(tk.Tk):
    def __init__(self, host: str, port: int, cafile: str) -> None:
        super().__init__()
        self.title("Office Chat — визуальный клиент")
        self.geometry("920x600")
        self.minsize(720, 480)

        self.host = tk.StringVar(value=host)
        self.port = tk.StringVar(value=str(port))
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.cafile = cafile
        self.events: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self.network: Optional[NetworkWorker] = None
        self.own_name = ""
        self.chats: list[Dict[str, Any]] = []
        self.current: Optional[Dict[str, Any]] = None
        self.pending_channel: Optional[Dict[str, Any]] = None

        self._build_login()
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.after(100, self._poll_events)

    def _build_login(self) -> None:
        self.login_frame = ttk.Frame(self, padding=32)
        self.login_frame.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(
            self.login_frame,
            text="OFFICE CHAT",
            font=("Arial", 22, "bold"),
        ).grid(row=0, column=0, columnspan=2, pady=(0, 24))

        fields = (
            ("Сервер", self.host, False),
            ("Порт", self.port, False),
            ("Имя", self.username, False),
            ("Пароль", self.password, True),
        )
        for row, (label, variable, secret) in enumerate(fields, start=1):
            ttk.Label(self.login_frame, text=label).grid(
                row=row, column=0, sticky="w", padx=(0, 12), pady=5
            )
            ttk.Entry(
                self.login_frame,
                textvariable=variable,
                width=30,
                show="•" if secret else "",
            ).grid(row=row, column=1, pady=5)

        buttons = ttk.Frame(self.login_frame)
        buttons.grid(row=5, column=0, columnspan=2, pady=(20, 0))
        ttk.Button(buttons, text="Войти", command=lambda: self._connect("login")).pack(
            side="left", padx=5
        )
        ttk.Button(
            buttons,
            text="Регистрация",
            command=lambda: self._connect("register"),
        ).pack(side="left", padx=5)
        self.login_status = ttk.Label(self.login_frame, text="")
        self.login_status.grid(row=6, column=0, columnspan=2, pady=(14, 0))

    def _build_chat(self) -> None:
        self.login_frame.destroy()
        root = ttk.Frame(self, padding=10)
        root.pack(fill="both", expand=True)

        sidebar = ttk.Frame(root, width=260)
        sidebar.pack(side="left", fill="y", padx=(0, 10))
        ttk.Label(sidebar, text=f"Чаты · {self.own_name}", font=("Arial", 14, "bold")).pack(
            anchor="w", pady=(0, 8)
        )
        self.chat_list = tk.Listbox(sidebar, width=30, activestyle="none")
        self.chat_list.pack(fill="both", expand=True)
        self.chat_list.bind("<Double-Button-1>", lambda _event: self._open_selected())

        actions = ttk.Frame(sidebar)
        actions.pack(fill="x", pady=(8, 0))
        ttk.Button(actions, text="Открыть", command=self._open_selected).pack(
            side="left"
        )
        ttk.Button(actions, text="Новый диалог", command=self._new_private).pack(
            side="left", padx=5
        )
        ttk.Button(actions, text="↻", width=3, command=self._request_chats).pack(
            side="right"
        )

        conversation = ttk.Frame(root)
        conversation.pack(side="left", fill="both", expand=True)
        self.chat_title = ttk.Label(
            conversation, text="Выберите чат", font=("Arial", 16, "bold")
        )
        self.chat_title.pack(anchor="w", pady=(0, 8))
        self.messages = tk.Text(conversation, wrap="word", state="disabled")
        self.messages.pack(fill="both", expand=True)

        compose = ttk.Frame(conversation)
        compose.pack(fill="x", pady=(8, 0))
        self.message_entry = ttk.Entry(compose)
        self.message_entry.pack(side="left", fill="x", expand=True)
        self.message_entry.bind("<Return>", lambda _event: self._send_message())
        ttk.Button(compose, text="Отправить", command=self._send_message).pack(
            side="left", padx=(8, 0)
        )

    def _connect(self, action: str) -> None:
        username = self.username.get().strip()
        password = self.password.get()
        if not username or not password:
            messagebox.showwarning("Недостаточно данных", "Введите имя и пароль.")
            return
        if action == "register":
            repeated = simpledialog.askstring(
                "Подтверждение", "Повторите пароль:", show="•", parent=self
            )
            if repeated is None:
                return
            if repeated != password:
                messagebox.showerror("Ошибка", "Пароли не совпадают.")
                return
        try:
            port = int(self.port.get())
        except ValueError:
            messagebox.showerror("Ошибка", "Порт должен быть числом.")
            return

        self.login_status.configure(text="Подключение...")
        self.network = NetworkWorker(self.events)
        self.network.start(
            self.host.get().strip(), port, action, username, password, self.cafile
        )

    def _poll_events(self) -> None:
        try:
            while True:
                event, payload = self.events.get_nowait()
                if event == "connected":
                    self.own_name = str(payload)
                    self._build_chat()
                    self._request_chats()
                    self.after(3000, self._refresh_tick)
                elif event == "packet":
                    self._handle_packet(payload)
                elif event == "error":
                    messagebox.showerror("Ошибка соединения", str(payload))
                    if hasattr(self, "login_status"):
                        self.login_status.configure(text="Подключение не выполнено")
        except queue.Empty:
            pass
        self.after(100, self._poll_events)

    def _refresh_tick(self) -> None:
        if self.network is not None:
            self._request_chats()
            self.after(3000, self._refresh_tick)

    def _send_packet(self, packet: Dict[str, Any]) -> None:
        if self.network is not None:
            self.network.send(packet)

    def _request_chats(self) -> None:
        self._send_packet({"type": "list_chats", "request_id": new_request_id()})

    def _request_history(self) -> None:
        if self.current is None:
            return
        self._send_packet(
            {
                "type": "get_history",
                "request_id": new_request_id(),
                "chat_type": self.current["type"],
                "target": self.current["id"],
            }
        )

    def _open_selected(self) -> None:
        selection = self.chat_list.curselection()
        if not selection:
            return
        target = self.chats[selection[0]]
        if target["type"] == "channel" and not target.get("is_member", False):
            self.pending_channel = target
            self._send_packet(
                {
                    "type": "join_channel",
                    "request_id": new_request_id(),
                    "channel": target["id"],
                }
            )
            return
        self.current = target
        self.chat_title.configure(text=str(target["title"]))
        self._request_history()

    def _new_private(self) -> None:
        recipient = simpledialog.askstring(
            "Новый диалог", "Имя пользователя:", parent=self
        )
        if recipient:
            self._send_packet(
                {
                    "type": "open_private_chat",
                    "request_id": new_request_id(),
                    "recipient": recipient.strip(),
                }
            )

    def _send_message(self) -> None:
        text = self.message_entry.get().strip()
        if not text or self.current is None:
            return
        packet: Dict[str, Any] = {
            "request_id": new_request_id(),
            "text": text,
        }
        if self.current["type"] == "general":
            packet["type"] = "chat_message"
        elif self.current["type"] == "private":
            packet.update(type="private_message", recipient=self.current["id"])
        else:
            packet.update(type="channel_message", channel=self.current["id"])
        self._send_packet(packet)
        self.message_entry.delete(0, "end")

    @staticmethod
    def _format_message(message: Dict[str, Any]) -> str:
        timestamp = str(message.get("sent_at", ""))
        if len(timestamp) >= 16:
            timestamp = f"{timestamp[8:10]}.{timestamp[5:7]} {timestamp[11:16]}"
        return f"[{timestamp}] {message.get('sender', '?')}: {message.get('text', '')}"

    def _replace_messages(self, lines: list[str]) -> None:
        self.messages.configure(state="normal")
        self.messages.delete("1.0", "end")
        self.messages.insert("end", "\n".join(lines))
        self.messages.configure(state="disabled")
        self.messages.see("end")

    def _append_message(self, line: str) -> None:
        self.messages.configure(state="normal")
        if self.messages.index("end-1c") != "1.0":
            self.messages.insert("end", "\n")
        self.messages.insert("end", line)
        self.messages.configure(state="disabled")
        self.messages.see("end")

    def _packet_chat_key(self, packet: Dict[str, Any]) -> tuple[str, str]:
        packet_type = packet.get("type")
        if packet_type == "message":
            return "general", "general"
        if packet_type == "channel_message":
            return "channel", str(packet.get("channel_id", "")).casefold()
        sender = str(packet.get("sender_id", ""))
        recipient = str(packet.get("recipient_id", ""))
        contact = recipient if sender.casefold() == self.own_name.casefold() else sender
        return "private", contact.casefold()

    def _handle_packet(self, packet: Dict[str, Any]) -> None:
        if packet.get("type") == "error":
            messagebox.showerror("Ошибка", str(packet.get("message", "Неизвестная ошибка")))
            return

        if packet.get("type") in {"message", "private_message", "channel_message"}:
            current_key = (
                (str(self.current["type"]), str(self.current["id"]).casefold())
                if self.current
                else None
            )
            if self._packet_chat_key(packet) == current_key:
                self._append_message(self._format_message(packet))
            else:
                self._request_chats()
            return

        if packet.get("type") != "response":
            return
        action = packet.get("action")
        if action == "list_chats":
            self.chats = list(packet.get("chats", []))
            self.chat_list.delete(0, "end")
            for chat in self.chats:
                marker = "● " if int(chat.get("unread_count", 0) or 0) else ""
                self.chat_list.insert("end", marker + str(chat.get("title", "Чат")))
        elif action == "get_history":
            if self.current is None:
                return
            response_key = (
                str(packet.get("chat_type", "")),
                str(packet.get("target", "")).casefold(),
            )
            current_key = (str(self.current["type"]), str(self.current["id"]).casefold())
            if response_key != current_key:
                return
            lines: list[str] = []
            unread_added = False
            for message in packet.get("messages", []):
                if message.get("is_unread") and not unread_added:
                    lines.append("──────── Новые сообщения ────────")
                    unread_added = True
                lines.append(self._format_message(message))
            self._replace_messages(lines or ["Сообщений пока нет."])
            self._request_chats()
        elif action == "open_private_chat":
            self.current = {
                "type": "private",
                "id": str(packet.get("recipient", "")).casefold(),
                "title": str(packet.get("title", "Личный чат")),
                "is_member": True,
            }
            self.chat_title.configure(text=str(self.current["title"]))
            self._request_history()
        elif action == "join_channel" and self.pending_channel is not None:
            self.current = self.pending_channel
            self.current["is_member"] = True
            self.pending_channel = None
            self.chat_title.configure(text=str(self.current["title"]))
            self._request_history()

    def _close(self) -> None:
        if self.network is not None:
            self.network.stop()
        self.destroy()


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Графический клиент Office Chat")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--cafile", default="certs/ca.crt")
    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_arguments()
    app = VisualChatClient(
        arguments.host, arguments.port, runtime_path(arguments.cafile)
    )
    app.mainloop()
