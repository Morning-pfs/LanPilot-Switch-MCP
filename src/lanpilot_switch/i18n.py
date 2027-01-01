"""Language resolution and validated, immutable resource snapshots."""

import ctypes
import os
import re
from collections import Counter
from functools import lru_cache
from importlib.resources import files
from string import Formatter
from types import MappingProxyType

from .storage import parse

LANGUAGES = {"en_US": "English", "zh_CN": "简体中文", "ja_JP": "日本語", "zh_TW": "繁體中文"}


def system_locale():
    name = ctypes.create_unicode_buffer(85)
    if ctypes.windll.kernel32.GetUserDefaultLocaleName(name, len(name)):
        return name.value
    return "en_US"


def normalize(code):
    if not isinstance(code, str):
        return None
    parts = code.split(".")[0].replace("-", "_").lower().split("_")
    if parts[0] == "zh":
        return "zh_TW" if {"tw", "hk", "mo", "hant"}.intersection(parts) else "zh_CN"
    return {"ja": "ja_JP", "en": "en_US"}.get(parts[0])


def choose(saved=None):
    return normalize(saved) or normalize(os.getenv("LANPILOT_LANG")) or normalize(system_locale()) or "en_US"


def signature(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Empty translation")
    patterns = Counter()
    for _, name, spec, conversion in Formatter().parse(text):
        if name is not None:
            if not re.fullmatch(r"[a-z][a-z_]*", name) or spec or conversion:
                raise ValueError("Only simple named placeholders are allowed")
            patterns[name] += 1
    return patterns


def validate(messages, reference):
    if messages.keys() != reference.keys():
        raise ValueError("Mismatched language keys")
    for key, value in messages.items():
        if signature(value) != signature(reference[key]):
            raise ValueError(f"Placeholders differ in {key}")


@lru_cache
def load(code):
    if code not in LANGUAGES:
        raise ValueError("Unknown language")
    resource = files("lanpilot_switch").joinpath("locales", code + ".json")
    messages = parse(resource.read_bytes())
    validate(messages, messages if code == "en_US" else load("en_US"))
    return MappingProxyType(messages)


class Language:
    """Callbacks and persistence run on the GUI thread."""

    def __init__(self, saved=None, persist=None):
        self.code = choose(saved)
        self.messages = load(self.code)
        self.persist = persist
        self.listeners = []

    def __call__(self, key, **values):
        return self.messages[key].format(**values)

    def switch(self, code, *, save=True):
        messages = load(code)
        if self.persist and save:
            self.persist(code)
        self.code, self.messages = code, messages
        for callback in self.listeners:
            callback()


def check_locales():
    language = Language()
    for code in LANGUAGES:
        language.switch(code)
        if not language("agent") or not language("setup"):
            raise ValueError("Missing title")
    return 0
