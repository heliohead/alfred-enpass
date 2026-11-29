import os
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUNDLE = "com.alfredapp.local.enpass-preview"
SEARCH = "3686F9F6-0DEC-43F2-AD52-D1F3C15B1F44"
ENTRY = "6AE1FAA7-C73B-4E57-A261-2E9458E7CC12"
CONTROL = "210837F9-9BE6-4F22-9536-40FFC004874C"
CALL = "E351DA9F-9653-4643-A3D3-232EDB55A84D"
TRIGGER = "8D650C92-6295-451C-B080-2EC596C96752"
FIELDS = "0C5A1997-A201-415D-B707-547329DCFB3A"
ACTION = "28AF7D20-F2AE-4566-A8EC-D9A7E8D5620D"
COPY = "AC754C68-E987-422B-8844-6055133BBF2D"
PASTE_READY = "53873063-04D7-4DCF-829D-BFC6C7CA0EB5"
PASTE = "79FE5A45-5F1A-49DC-B9C8-963C5EDE3C6B"


def workflow_object(uid, kind, config, version=1):
    return {"uid": uid, "type": "alfred.workflow." + kind, "version": version, "config": config}


def edge(uid):
    return {"destinationuid": uid, "modifiers": 0, "modifiersubtext": "", "vitoclose": False}


def script(command):
    return {"type": 0, "escaping": 4, "scriptargtype": 1, "script": "./enpass-preview " + command}


def script_filter(command, title, keyword=None):
    config = {
        **script(command),
        "title": title,
        "subtext": "Enpass Preview",
        "argumenttype": 1,
        "argumenttrimmode": 0,
        "argumenttreatemptyqueryasnil": False,
        "alfredfiltersresults": False,
        "withspace": True,
        "queuemode": 1,
        "queuedelaymode": 0,
        "queuedelaycustom": 1,
        "queuedelayimmediatelyinitially": False,
    }
    if keyword is not None:
        config["keyword"] = keyword
    return config


def branch(uid, mode):
    return workflow_object(uid, "utility.filter", {
        "inputstring": "{var:enpass_entry}", "matchstring": "", "matchmode": mode, "matchcasesensitive": True,
    })


def metadata():
    return {
        "name": "Enpass Preview",
        "bundleid": BUNDLE,
        "version": "0.1.2",
        "createdby": "Local fork of v-braun/alfred-enpass",
        "description": "Search a local Enpass snapshot and copy a selected field",
        "readme": (ROOT / "workflow" / "USAGE.md").read_text(),
        "variables": {"enpass_entry": ""},
        "userconfigurationconfig": [{
            "type": "textfield",
            "variable": "enpass_vault",
            "label": "Vault Folder",
            "description": "Enter the path to the folder containing vault.enpassdb and vault.json. Use the demo vault for your first test.",
            "config": {"default": "", "placeholder": "~/Projects/alfred-enpass/dist/Demo Vault", "trim": True, "required": False},
        }],
        "connections": {
            SEARCH: [edge(ENTRY), edge(CONTROL)],
            ENTRY: [edge(CALL)],
            CONTROL: [edge(ACTION)],
            TRIGGER: [edge(FIELDS)],
            FIELDS: [edge(COPY)],
            COPY: [edge(PASTE_READY)],
            PASTE_READY: [edge(PASTE)],
        },
        "objects": [
            workflow_object(SEARCH, "input.scriptfilter", script_filter('search "$1"', "Search Enpass Preview", "enpl"), 3),
            branch(ENTRY, 1),
            branch(CONTROL, 0),
            workflow_object(CALL, "output.callexternaltrigger", {
                "externaltriggerid": "fields", "workflowbundleid": "self", "passinputasargument": False, "passvariables": True,
            }),
            workflow_object(TRIGGER, "trigger.external", {"triggerid": "fields"}),
            workflow_object(FIELDS, "input.scriptfilter", script_filter("fields", "Select a field to copy"), 3),
            workflow_object(ACTION, "action.script", script('act "$1"'), 2),
            workflow_object(COPY, "action.script", script('copy "$1"'), 2),
            workflow_object(PASTE_READY, "utility.filter", {
                "inputstring": "{query}", "matchstring": "paste-ready", "matchmode": 0, "matchcasesensitive": True,
            }),
            workflow_object(PASTE, "output.dispatchkeycombo", {
                "count": 1, "keychar": "v", "keycode": -1, "keymod": 1048576, "overridewithargument": False,
            }),
        ],
        "uidata": {
            uid: {"xpos": x, "ypos": y} for uid, x, y in [
                (SEARCH, 25, 40), (ENTRY, 210, 40), (CONTROL, 210, 180), (CALL, 395, 40),
                (TRIGGER, 25, 320), (FIELDS, 210, 320), (ACTION, 395, 180),
                (COPY, 395, 320), (PASTE_READY, 580, 320), (PASTE, 765, 320),
            ]
        },
    }


def package(target):
    with tempfile.TemporaryDirectory(prefix="enpass-preview-build-") as temp:
        stage = Path(temp)
        subprocess.run(["go", "build", "-trimpath", "-o", stage / "enpass-preview", "./cmd/enpass-preview"], cwd=ROOT, check=True)
        subprocess.run(["/usr/bin/swiftc", "-O", ROOT / "workflow" / "clipboard.swift", "-o", stage / "enpass-clipboard"], check=True)
        shutil.copyfile(ROOT / "resources" / "logo.png", stage / "icon.png")
        with (stage / "info.plist").open("wb") as file:
            plistlib.dump(metadata(), file)
        target.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in stage.iterdir():
                archive.write(file, file.name)


if __name__ == "__main__":
    if os.uname().sysname != "Darwin":
        raise SystemExit("Build Enpass Preview on macOS")
    target = ROOT / "dist" / "Enpass Preview.alfredworkflow"
    package(target)
    print(target)
