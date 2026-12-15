import difflib, http.cookiejar, json, os, re, ssl, sys, threading, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OPTS = {}
try:
    with open("/data/options.json") as f:
        OPTS = json.load(f)
except Exception:
    pass

HOST = (OPTS.get("console_host") or os.environ.get("CONSOLE_HOST") or "").strip()
USER = (OPTS.get("username") or os.environ.get("PROTECT_USER") or "").strip()
PASSWORD = (OPTS.get("password") or os.environ.get("PROTECT_PASSWORD") or "")
INGRESS_IP = os.environ.get("INGRESS_IP", "172.30.32.2")
ALLOWED = {INGRESS_IP} | {str(x).strip() for x in (OPTS.get("extra_allowed_ips") or []) if str(x).strip()}
PORT = int(os.environ.get("PORT", "8099"))
SECRETS = [s for s in (PASSWORD,) if s]

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def log(*a):
    msg = " ".join(str(x) for x in a)
    for s in SECRETS:
        msg = msg.replace(s, "***")
    print(msg, flush=True)


class Protect:
    """One signed in Protect session that signs in again by itself when it expires."""

    def __init__(self):
        self.lock = threading.Lock()
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), urllib.request.HTTPSHandler(context=CTX))
        self.csrf = ""
        self.ok = False

    def _remember(self, resp):
        t = resp.headers.get("X-Updated-CSRF-Token") or resp.headers.get("X-CSRF-Token")
        if t:
            self.csrf = t

    def login(self):
        # Start clean: Protect refuses (403) a sign in that still carries the old session cookie.
        self.jar.clear()
        self.csrf = ""
        body = json.dumps({"username": USER, "password": PASSWORD, "remember": True, "token": ""}).encode()
        req = urllib.request.Request("https://%s/api/auth/login" % HOST, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "Accept": "application/json"})
        try:
            with self.opener.open(req, timeout=15) as r:
                self._remember(r)
                r.read()
        except urllib.error.HTTPError as e:
            self.ok = False
            raise RuntimeError("Protect rejected the login (%s). Check the username and password in the app configuration." % e.code)
        except Exception as e:
            self.ok = False
            raise RuntimeError("Could not reach Protect (%s)" % e.__class__.__name__)
        self.ok = True
        log("Signed in to Protect")

    def get(self, path, params=None, raw=False):
        qs = urllib.parse.urlencode(params or [], doseq=True)
        url = "https://%s%s%s" % (HOST, path, ("?" + qs) if qs else "")
        for attempt in (0, 1):
            with self.lock:
                if not self.ok:
                    self.login()
            req = urllib.request.Request(url, headers={"Accept": "application/json", "X-CSRF-Token": self.csrf})
            try:
                with self.opener.open(req, timeout=30) as r:
                    self._remember(r)
                    data = r.read()
                    return (r.status, data) if raw else json.loads(data or b"null")
            except urllib.error.HTTPError as e:
                if e.code in (401, 403) and attempt == 0:
                    self.ok = False
                    continue
                if raw:
                    return e.code, e.read()
                raise RuntimeError("Protect answered %s" % e.code)
            except Exception as e:
                raise RuntimeError("Could not reach Protect (%s)" % e.__class__.__name__)

    def send(self, method, path, body=None):
        """A change (PATCH, POST, DELETE). Returns the status code; Protect often answers with an empty body."""
        data = None if body is None else json.dumps(body).encode()
        for attempt in (0, 1):
            with self.lock:
                if not self.ok:
                    self.login()
            headers = {"Accept": "application/json", "X-CSRF-Token": self.csrf}
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request("https://%s%s" % (HOST, path), data=data, method=method, headers=headers)
            try:
                with self.opener.open(req, timeout=30) as r:
                    self._remember(r)
                    r.read()
                    return r.status
            except urllib.error.HTTPError as e:
                # 401 is an expired session. 403 on a change means this account may not make it.
                if e.code == 401 and attempt == 0:
                    self.ok = False
                    continue
                return e.code
            except Exception as e:
                raise RuntimeError("Could not reach Protect (%s)" % e.__class__.__name__)


P = Protect()
FACE_ADMINS = {str(x).strip() for x in (OPTS.get("face_admins") or []) if str(x).strip()}
GROUPS = "/proxy/protect/api/recognition/face/groups"
FACE_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")
CROP_ID = re.compile(r"[A-Za-z0-9_-]{6,80}")


def clean_id(value, pattern=FACE_ID):
    value = str(value or "").strip()
    if not pattern.fullmatch(value):
        raise ValueError("bad id")
    return value


def faces():
    """Every face group in Protect, split into people who have a name and faces still waiting for one."""
    known, unknown = [], []
    for page in range(1, 21):
        data = P.get(GROUPS, [("labels", "groupType:known,groupType:interest,groupType:unknown"), ("minConfidence", 30),
                              ("orderBy", "name"), ("orderDirection", "asc"), ("pageSize", 100), ("page", page)])
        for g in data.get("groups") or []:
            name = str(g.get("name") or g.get("matchedName") or "").strip()
            row = {"id": g.get("id"), "name": name, "count": g.get("detectionsCount") or 0, "last": g.get("lastDetectedAt") or 0}
            (known if name else unknown).append(row)
        if not (data.get("links") or {}).get("next"):
            break
    known.sort(key=lambda r: r["name"].lower())
    unknown.sort(key=lambda r: r["last"], reverse=True)
    return {"ok": True, "known": known, "unknown": unknown}


def person(q):
    """The recent times Protect saw one face, newest first, each with its picture and clip."""
    gid = clean_id((q.get("id") or [""])[0])
    data = P.get("/proxy/protect/api/detection-search", [("excludeMotion", "true"), ("labels", "group:" + gid),
                 ("labels", "smartDetectType:face"), ("orderDirection", "DESC"), ("limit", 100)])
    out = []
    for ev in data.get("events") or []:
        for t in (ev.get("metadata") or {}).get("detectedThumbnails") or []:
            if t.get("type") == "face" and (t.get("group") or {}).get("id") == gid and t.get("objectId") and t.get("croppedId"):
                out.append({"object": t["objectId"], "thumb": t["croppedId"], "event": ev.get("id"), "camera": ev.get("camera"),
                            "start": ev.get("start"), "seen": t.get("clockBestWall") or ev.get("start")})
    return {"ok": True, "faces": out}


def recent():
    """The latest faces seen on any camera, newest first, each with its name if it has one."""
    people = faces()
    names = {p["id"]: p["name"] for p in people["known"]}
    data = P.get("/proxy/protect/api/detection-search", [("excludeMotion", "true"), ("labels", "smartDetectType:face"),
                 ("orderDirection", "DESC"), ("limit", 100)])
    out = []
    for ev in data.get("events") or []:
        seen = set()
        for t in (ev.get("metadata") or {}).get("detectedThumbnails") or []:
            gid = (t.get("group") or {}).get("id")
            if t.get("type") != "face" or not gid or gid in seen or not t.get("objectId") or not t.get("croppedId"):
                continue
            seen.add(gid)
            out.append({"object": t["objectId"], "thumb": t["croppedId"], "event": ev.get("id"), "camera": ev.get("camera"),
                        "start": ev.get("start"), "seen": t.get("clockBestWall") or ev.get("start"),
                        "group": gid, "name": names.get(gid, "")})
    out.sort(key=lambda r: r["seen"] or 0, reverse=True)
    return {"ok": True, "faces": out, "known": people["known"], "unknown": people["unknown"]}


def group_of(event, obj):
    ev = P.get("/proxy/protect/api/events/" + event)
    for t in ((ev or {}).get("metadata") or {}).get("detectedThumbnails") or []:
        if t.get("objectId") == obj:
            return (t.get("group") or {}).get("id")
    return None


def one_face(body):
    """Put a name on a single sighting: join an existing person, or split it off and name it as a new one."""
    obj, event = clean_id(body.get("object"), CROP_ID), clean_id(body.get("event"), CROP_ID)
    if body.get("target"):
        status = P.send("POST", "/proxy/protect/api/recognition/face/assign-group",
                        {"objectIds": [obj], "groupId": clean_id(body.get("target"))})
        return status, {}
    name = " ".join(str(body.get("name") or "").split())[:80]
    if not name:
        return 400, {}
    old = clean_id(body.get("from"))
    status = P.send("POST", "/proxy/protect/api/recognition/v2/misrecognition", {"objectIds": [obj]})
    if status >= 300:
        return status, {}
    for _ in range(8):
        time.sleep(1)
        gid = group_of(event, obj)
        if gid and gid != old and FACE_ID.fullmatch(gid):
            return P.send("PATCH", GROUPS + "/" + gid, {"name": name}), {}
    return status, {"queued": True}


def face_write(route, body):
    """Changes to the face database. Each one maps to a single Protect call."""
    extra = {}
    if route == "/face-one":
        status, extra = one_face(body)
        if status == 400:
            return 400, {"ok": False, "error": "give a name"}
    elif route == "/face-name":
        gid = clean_id(body.get("id"))
        name = " ".join(str(body.get("name") or "").split())[:80]
        if not name:
            return 400, {"ok": False, "error": "give a name"}
        status = P.send("PATCH", GROUPS + "/" + gid, {"name": name})
    elif route == "/face-merge":
        source, target = clean_id(body.get("source")), clean_id(body.get("target"))
        if source == target:
            return 400, {"ok": False, "error": "same person"}
        status = P.send("POST", "/proxy/protect/api/recognition/v2/merge-group", {"fromGroupIds": [source], "toGroupId": target})
    elif route == "/face-wrong":
        ids = [clean_id(x, CROP_ID) for x in (body.get("objects") or [])][:60]
        if not ids:
            return 400, {"ok": False, "error": "pick a picture"}
        status = P.send("POST", "/proxy/protect/api/recognition/v2/misrecognition", {"objectIds": ids})
    elif route == "/face-delete":
        status = P.send("DELETE", GROUPS + "/" + clean_id(body.get("id")))
    else:
        return 404, {"ok": False, "error": "unknown route"}
    log("Face change", route, "answered", status)
    if status == 403:
        return 502, {"ok": False, "error": "the Protect account used here is view only, so it cannot change faces"}
    if status >= 300:
        return 502, {"ok": False, "error": "Protect answered %s" % status}
    return 200, dict({"ok": True}, **extra)

NLS = "/proxy/protect/api/detection-nls"


# Words that ask a question without describing anything, so "show me Dan yesterday" is still just a name.
FILLER = set("show me find of when did was were is are the a an any all clip clips video videos footage search for "
             "i want to see saw seen who has have came come coming go went leaving left arrive arrived here there "
             "home house at on in from and or with time times please his her their".split())
TIMEWORDS = set("today tonight yesterday ago since before after between last past this week month day days hour hours "
                "weeks months morning afternoon evening night monday tuesday wednesday thursday friday saturday sunday "
                "january february march april may june july august september october november december am pm".split())
NOT_ALONE = {"man", "mail"}
_known = {"at": 0.0, "rows": []}


def known_people():
    if time.time() - _known["at"] > 120:
        _known.update(at=time.time(), rows=faces()["known"])
    return _known["rows"]


def named_in(text):
    """Saved people named in the words, and the words left over that describe something else."""
    words = [w[:-2] if w.endswith("'s") else w for w in re.findall(r"[a-z']+", text.lower().replace("\u2019", "'"))]
    joined = " " + " ".join(words) + " "
    people = [(p, p["name"].lower().split()) for p in known_people()]
    hits = [(p, n) for p, n in people if " " + " ".join(n) + " " in joined]
    if not hits:
        hits = [(p, n) for p, n in people if any(len(w) >= 3 and w not in NOT_ALONE and w in words for w in n)]
    used = {w for _, n in hits for w in n}
    rest = [w for w in words if w not in used and w not in FILLER and w not in TIMEWORDS]
    if not hits and rest:
        # A slightly misspelled name, only when every describing word is close to a saved name.
        vocab = {w for _, n in people for w in n if len(w) >= 4}
        close = [difflib.get_close_matches(w, vocab, 3, 0.8) for w in rest]
        if all(close):
            want = {w for c in close for w in c}
            hits, rest = [(p, n) for p, n in people if want & set(n)], []
    return [p for p, _ in hits], rest


def sightings(people, start, end, cams):
    """Every event Protect has filed under these faces, newest first."""
    def one(p):
        params = [("excludeMotion", "true"), ("labels", "group:" + clean_id(p["id"])), ("labels", "smartDetectType:face"),
                  ("orderDirection", "DESC"), ("limit", 100)]
        if start and end:
            params += [("start", int(start)), ("end", int(end))]
        return p["name"], P.get("/proxy/protect/api/detection-search", params).get("events") or []

    found = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        for name, evs in ex.map(one, people[:12]):
            for ev in evs:
                if cams and ev.get("camera") not in cams:
                    continue
                row = found.setdefault(ev.get("id"), {"id": ev.get("id"), "camera": ev.get("camera"), "start": ev.get("start"),
                                                      "match": {"type": "face", "name": name}})
                if name not in row["match"]["name"]:
                    row["match"]["name"] += ", " + name
    return sorted(found.values(), key=lambda x: x.get("start") or 0, reverse=True)[:200]


def smart_search(q):
    """Protect's own plain English search (Find Anything). Protect reads the words, ranks the detections
    and, unless a range is passed, reads any day or time out of the sentence itself."""
    text = " ".join(str((q.get("q") or [""])[0]).split())[:200]
    if not text:
        return {"ok": False, "error": "type something to search for"}
    base = [("searchText", text), ("limit", 100)]
    start, end = (q.get("start") or [""])[0], (q.get("end") or [""])[0]
    if start and end:
        base += [("start", int(start)), ("end", int(end)), ("ignoreTimeFilterFromText", "true")]
    # Protect takes one camera at a time, so several picked cameras are asked one by one.
    cams = [clean_id(x, CROP_ID) for x in (q.get("camera") or [""])[0].split(",") if x][:40] or [None]

    def ask(cam):
        return P.get(NLS, base + ([("cameras", cam)] if cam else []))

    people, rest = named_in(text)
    picked = [c for c in cams if c]
    if people and not rest:
        # Just a name: Protect's lookalike ranking mixes in other faces, so use what it filed under that person.
        window = [int(start), int(end)] if start and end else None
        if not window and set(re.findall(r"[a-z]+", text.lower())) & TIMEWORDS:
            cond = P.get(NLS, [("searchText", text), ("limit", 1)]).get("searchCondition") or {}
            if cond.get("startTime") and cond.get("endTime"):
                window = [cond["startTime"], cond["endTime"]]
        events = sightings(people, *(window or [None, None]), picked)
        return {"ok": True, "count": len(events), "window": window, "events": events}

    with ThreadPoolExecutor(max_workers=4) as ex:
        replies = list(ex.map(ask, cams))
    events, seen, window = [], set(), None
    for data in replies:
        cond = data.get("searchCondition") or {}
        if cond.get("startTime") and cond.get("endTime"):
            window = [cond["startTime"], cond["endTime"]]
        for d in data.get("detections") or []:
            eid = d.get("eventId")
            if not eid or eid in seen:
                continue
            seen.add(eid)
            events.append({"id": eid, "camera": d.get("cameraId"), "start": d.get("eventStart") or d.get("detectedAt"),
                           "match": {"type": d.get("type"), "name": d.get("matchedGroupName") or ""}})
    events.sort(key=lambda x: x.get("start") or 0, reverse=True)
    if people:
        # A name plus a description: keep the described matches that are that person, else show the person.
        theirs = {x["id"]: x for x in sightings(people, *(window or [start, end]), picked)}
        events = [theirs[x["id"]] for x in events if x["id"] in theirs] or list(theirs.values())
    return {"ok": True, "count": len(events), "window": window, "events": events}


def fetch_window(start_ms, end_ms, types, limit=1000):
    out, offset = [], 0
    while True:
        params = [("start", start_ms), ("end", end_ms), ("orderDirection", "DESC"), ("limit", limit), ("offset", offset)] + [("types", t) for t in types]
        page = P.get("/proxy/protect/api/events", params)
        if not isinstance(page, list):
            break
        out.extend(page)
        if len(page) < limit or offset > 20000:
            break
        offset += limit
    return out


def face_of(ev):
    """Return the best recognized Known Face on an event as (name, face id, confidence), or None."""
    md = ev.get("metadata") or {}
    thumbs = md.get("detectedThumbnails") or md.get("detected_thumbnails") or []
    best = None
    for t in thumbs:
        if str(t.get("type") or "").lower() != "face":
            continue
        name = str(t.get("name") or "").strip()
        if not name:
            continue
        labels = [str(x) for x in (t.get("labels") or [])]
        gid = next((l.split(":", 1)[1] for l in labels if l.startswith("group:")), None)
        try:
            conf = float(t.get("confidence") or 0)
        except (TypeError, ValueError):
            conf = 0.0
        if best is None or conf > best[2]:
            best = (name, gid, conf)
    return best


def who(q):
    """Name of the person Protect recognized, for one event id or for the newest event on a camera."""
    debug = (q.get("debug") or [""])[0] == "1"
    eid = (q.get("event") or [""])[0].strip()
    if eid:
        if not re.fullmatch(r"[0-9a-fA-F-]{8,64}", eid):
            return {"ok": False, "error": "bad event id"}
        ev = P.get("/proxy/protect/api/events/" + eid)
        events = [ev] if isinstance(ev, dict) else []
    else:
        cam = (q.get("camera") or [""])[0].strip()
        if not cam:
            return {"ok": False, "error": "give event or camera"}
        now = int(time.time() * 1000)
        since = int((q.get("since") or [now - 120000])[0])
        events = [e for e in fetch_window(since, now, ["smartDetectZone"], limit=100) if (e.get("camera") or e.get("cameraId")) == cam]
        events.sort(key=lambda e: e.get("start") or 0, reverse=True)
    out = {"ok": True, "name": None, "face_id": None, "confidence": None, "event": None, "ended": None, "checked": len(events)}
    for ev in events:
        f = face_of(ev)
        if f:
            out.update(name=f[0], face_id=f[1], confidence=f[2], event=ev.get("id"), ended=ev.get("end") is not None)
            break
    if out["name"] is None and events:
        out.update(event=events[0].get("id"), ended=events[0].get("end") is not None)
    if debug and events:
        md = events[0].get("metadata") or {}
        out["debug"] = {"keys": sorted(events[0].keys()), "thumbs": [{k: v for k, v in t.items() if k in ("type", "name", "labels", "confidence")} for t in (md.get("detectedThumbnails") or [])][:5]}
    return out


SUPERVISOR_TOKEN = os.environ.get("SUPERVISOR_TOKEN", "")
NAME_HELPER = (OPTS.get("name_helper") or "input_text.protect_recognized_face").strip()
NAMED = {}


def publish_name(camera, event_id, name):
    """Write 'seconds|camera|event|name' into a Home Assistant helper so automations can read who was recognized."""
    value = "%d|%s|%s|%s" % (int(time.time()), camera, event_id, name)[:255]
    body = json.dumps({"entity_id": NAME_HELPER, "value": value}).encode()
    req = urllib.request.Request("http://supervisor/core/api/services/input_text/set_value", data=body, method="POST",
                                 headers={"Authorization": "Bearer " + SUPERVISOR_TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        r.read()


CAM_ENTITIES = {
    "6aee148002876203e41b8dd9": "camera.front_doorbell_high_resolution_channel",
    "6b0f588003acf603e404d9b9": "camera.patio_doorbell_high_resolution_channel",
}
CAM_ENTITIES.update(OPTS.get("camera_entities") or {})
LOGGED = {}


def log_name(camera, event_id, name):
    """Keep the name with the clip itself: one logbook entry '<event id>|<name>' on the camera entity, which the NVR lists read."""
    ent = CAM_ENTITIES.get(camera)
    if not ent or not name:
        return
    body = json.dumps({"name": "Recognized face", "message": "%s|%s" % (event_id, name), "entity_id": ent, "domain": "camera"}).encode()
    req = urllib.request.Request("http://supervisor/core/api/services/logbook/log", data=body, method="POST",
                                 headers={"Authorization": "Bearer " + SUPERVISOR_TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        r.read()


def log_clip_names(ev, cam, name):
    """Attach the name to the detection and to any doorbell press that happened while that person was in view."""
    eid = ev.get("id")
    if LOGGED.get(eid) != name:
        log_name(cam, eid, name)
        LOGGED[eid] = name
    start = ev.get("start") or 0
    end = ev.get("end") or int(time.time() * 1000)
    for r in fetch_window(start - 60000, end + 60000, ["ring"], limit=50):
        rid = r.get("id")
        if not rid or (r.get("camera") or r.get("cameraId")) != cam:
            continue
        if LOGGED.get(rid) != name:
            log_name(cam, rid, name)
            LOGGED[rid] = name
    if len(LOGGED) > 800:
        for k in list(LOGGED)[:400]:
            LOGGED.pop(k, None)


def backfill(q):
    """One time catch up: log the names Protect already recognized in the last N hours (default 24, up to 168)."""
    hours = max(1, min(int(float((q.get("hours") or ["24"])[0])), 168))
    now = int(time.time() * 1000)
    done = 0
    for ev in fetch_window(now - hours * 3600000, now, ["smartDetectZone"], limit=500):
        f = face_of(ev)
        if f:
            log_clip_names(ev, ev.get("camera") or ev.get("cameraId") or "", f[0])
            done += 1
    return {"ok": True, "hours": hours, "named_events": done}


def watch_names():
    """Every few seconds look at fresh detections and tell Home Assistant the moment Protect puts a name on a face."""
    if not SUPERVISOR_TOKEN:
        log("No Home Assistant access, names will not be published")
        return
    while True:
        try:
            now = int(time.time() * 1000)
            for ev in fetch_window(now - 180000, now, ["smartDetectZone"], limit=100):
                eid = ev.get("id")
                if not eid:
                    continue
                f = face_of(ev)
                name = f[0] if f else ""
                if name:
                    try:
                        log_clip_names(ev, ev.get("camera") or ev.get("cameraId") or "", name)
                    except Exception as e:
                        log("Clip name log failed:", e)
                if not name and ev.get("end") is None:
                    continue
                if eid in NAMED and NAMED[eid] == name:
                    continue
                if eid in NAMED and not name:
                    continue
                cam = ev.get("camera") or ev.get("cameraId") or ""
                publish_name(cam, eid, name)
                NAMED[eid] = name
                log("Published", "name" if name else "no name", "for event", eid)
            if len(NAMED) > 500:
                for k in list(NAMED)[:250]:
                    NAMED.pop(k, None)
        except Exception as e:
            log("Name watch failed:", e)
            time.sleep(10)
        time.sleep(3)


class Handler(BaseHTTPRequestHandler):
    server_version = "ProtectSearch/0.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _image(self, path):
        status, data = P.get(path, raw=True)
        if status != 200:
            return self._send(404, {"ok": False, "error": "no picture"})
        self.send_response(200)
        self.send_header("Content-Type", "image/png" if data[:4] == b"\x89PNG" else "image/jpeg")
        self.send_header("Cache-Control", "private, max-age=600")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _may_edit_faces(self):
        """With face_admins set, only those Home Assistant users (named by ingress) reach the face screens."""
        return not FACE_ADMINS or self.headers.get("X-Remote-User-Id", "") in FACE_ADMINS

    def do_POST(self):
        if self.client_address[0] not in ALLOWED or not self._may_edit_faces():
            return self._send(403, {"ok": False, "error": "forbidden"})
        try:
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._send(415, {"ok": False, "error": "send JSON"})
            size = int(self.headers.get("Content-Length") or 0)
            if not 0 < size <= 20000:
                return self._send(400, {"ok": False, "error": "bad body"})
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                return self._send(400, {"ok": False, "error": "bad body"})
            return self._send(*face_write(urllib.parse.urlsplit(self.path).path.rstrip("/"), body))
        except ValueError as e:
            return self._send(400, {"ok": False, "error": str(e)})
        except Exception as e:
            log("Request failed:", e)
            return self._send(502, {"ok": False, "error": str(e)})

    def do_GET(self):
        if self.client_address[0] not in ALLOWED:
            return self._send(403, {"ok": False, "error": "forbidden", "from": self.client_address[0]})
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        route = u.path.rstrip("/")
        try:
            if route in ("/faces", "/recent", "/person", "/face-image", "/face-crop"):
                if not self._may_edit_faces():
                    return self._send(403, {"ok": False, "error": "forbidden"})
                if route == "/faces":
                    return self._send(200, faces())
                if route == "/recent":
                    return self._send(200, recent())
                if route == "/person":
                    return self._send(200, person(q))
                if route == "/face-image":
                    return self._image(GROUPS + "/" + clean_id((q.get("id") or [""])[0]) + "/image")
                return self._image("/proxy/protect/api/thumbnails/" + clean_id((q.get("id") or [""])[0], CROP_ID))
            if route == "/search":
                return self._send(200, smart_search(q))
            if route == "/who":
                return self._send(200, who(q))
            if route == "/backfill":
                return self._send(200, backfill(q))
            if route == "/probe":
                path = (q.get("path") or [""])[0]
                if not path.startswith("/proxy/protect/api/") or ".." in path:
                    return self._send(400, {"ok": False, "error": "path must start with /proxy/protect/api/"})
                params = [(k, v) for k, vs in q.items() if k != "path" for v in vs]
                status, data = P.get(path, params, raw=True)
                text = data.decode("utf-8", "replace")
                return self._send(200, {"ok": True, "status": status, "bytes": len(text), "body": text[: int((q.get("max") or ["6000"])[0])]})
            return self._send(200, {"ok": True, "service": "UniFi Protect Search", "signed_in": P.ok})
        except Exception as e:
            log("Request failed:", e)
            return self._send(502, {"ok": False, "error": str(e)})


def main():
    if not HOST or not USER or not PASSWORD:
        log("Set console_host, username and password in the app configuration, then restart.")
        sys.exit(1)
    try:
        P.login()
    except Exception as e:
        log("First sign in failed:", e)
    threading.Thread(target=watch_names, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    log("UniFi Protect Search listening on port", PORT)
    srv.serve_forever()


if __name__ == "__main__":
    main()
