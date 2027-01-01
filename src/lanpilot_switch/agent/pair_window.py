"""One local window, one budget across all addresses. No automatic restart."""

import math
import secrets
import time

from lanpilot_switch import pairing as protocol


class Window:
    def __init__(self, certificate, clock=time.monotonic):
        self.clock = clock
        self.code = f"{secrets.randbelow(1_000_000):06d}"
        self.session = secrets.token_bytes(protocol.SID)
        self.identity = protocol.context(self.session, certificate)
        self.expires = clock() + 60
        self.failures = 0
        self.nonces = set()
        self.verifying = set()
        self.pending = {}
        self.reserved = {}
        self.tickets = set()
        self.recent = {}
        self.reset = 0
        self.listener = None

    def discard(self):
        self.code = None
        self.pending.clear()
        self.verifying.clear()
        self.reserved.clear()
        if self.listener:
            self.listener.stop()

    def admit(self, peer):
        # Bound unauthenticated work, including malformed requests. FINISH
        # is already bound to a single ticket and must remain available.
        now = self.clock()
        if now >= self.reset:
            self.recent.clear()
            self.reset = now + 1
        if self.recent.get(peer, 0) >= 12 or (peer not in self.recent and len(self.recent) >= 64):
            raise ValueError
        self.recent[peer] = self.recent.get(peer, 0) + 1

    def seconds(self):
        return max(0, math.ceil(self.expires - self.clock()))

    def expired(self):
        now = self.clock()
        for ticket, attempt in list(self.pending.items()):
            if now >= attempt[0]:
                del self.pending[ticket]
        return now >= self.expires


def current(state):
    # Caller holds State.lock. Expiry does not depend on a Tk tick.
    window = state.pairing
    if window and window.expired():
        state.cancel_pairing("pair_timeout")
    if state.paused or state.closing or state.epoch.is_set() or not state.pairing:
        raise ValueError
    return state.pairing


def start(state, packet, peer):
    """B is the OPAQUE client. Only a blinded KE1 leaves B before finish."""
    if len(packet) != 2 * protocol.SID:
        raise ValueError
    nonce = packet[protocol.SID :]
    with state.lock:
        window = current(state)
        if (
            packet[: protocol.SID] != window.session
            or nonce in window.nonces
            or len(window.pending) + len(window.reserved) >= 3
            or peer in window.reserved
            or peer in window.verifying
            or any(attempt[1] == peer for attempt in window.pending.values())
        ):
            raise ValueError
        window.nonces.add(nonce)
        window.reserved[peer] = nonce
        ticket = secrets.token_bytes(protocol.SID)
        identity = window.identity + nonce + ticket
        password = identity + window.code.encode("ascii")
    try:
        login = protocol.opaque.client_login_start(password)
        first = login.get_message()
        private = login.get_state()
        with state.lock:
            if (
                current(state) is not window
                or ticket in window.tickets
                or window.reserved.get(peer) != nonce
                or len(first) != protocol.KE1
            ):
                raise ValueError
            window.tickets.add(ticket)
            del window.reserved[peer]
            window.pending[ticket] = (window.clock() + 8, peer, private, identity, first)
            return ticket + first
    finally:
        with state.lock:
            if window.reserved.get(peer) == nonce:
                del window.reserved[peer]


def finish(state, packet, peer):
    """Only an admitted, single-use KE2 can spend a failure. Never refund
    an in-flight verification because the caller disconnected or timed out.
    """
    if len(packet) != 2 * protocol.SID + protocol.KE2:
        raise ValueError
    ticket = packet[protocol.SID : 2 * protocol.SID]
    second = packet[2 * protocol.SID :]
    with state.lock:
        window = current(state)
        if (
            packet[: protocol.SID] != window.session
            or ticket not in window.pending
            or window.failures + len(window.verifying) >= 3
        ):
            raise ValueError
        _, source, private, identity, first = window.pending[ticket]
        if peer != source:
            raise ValueError
        del window.pending[ticket]
        window.verifying.add(peer)
        password = identity + window.code.encode("ascii")
        epoch, token_epoch = state.epoch, state.token_epoch
        token = state.cfg["token"]
    failed = False
    try:
        # Native PAKE and encryption run outside the admission lock.
        try:
            auth = protocol.opaque.client_login_finish(password, private, second)
        except ValueError:
            failed = True
            raise
        last = auth.get_message()
        encrypted = protocol.seal(auth.get_session_key(), identity + first + second + last, token)
        with state.lock:
            if (
                current(state) is not window
                or state.epoch is not epoch
                or state.token_epoch != token_epoch
                or state.cfg["token"] != token
            ):
                raise ValueError
            state.cancel_pairing("pair_success")
            return last + encrypted
    finally:
        with state.lock:
            window.verifying.discard(peer)
            if failed and state.pairing is window:
                window.failures += 1
                if window.failures == 3:
                    state.cancel_pairing("pair_locked")
