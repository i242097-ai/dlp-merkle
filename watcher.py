import sys, os, shutil, time, requests
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

API = os.environ.get("API", "http://localhost:5000/api/scan")
WATCH = sys.argv[1]
QUAR = "quarantine"
os.makedirs(QUAR, exist_ok=True)

class Handler(FileSystemEventHandler):
    def on_created(self, e):
        if e.is_directory:
            return
        time.sleep(0.5)
        try:
            with open(e.src_path, "rb") as f:
                r = requests.post(API, files={"file": (os.path.basename(e.src_path), f)}, timeout=15).json()
        except Exception as ex:
            print("ERROR contacting gateway:", ex)
            return
        if r["verdict"] == "BLOCK":
            shutil.move(e.src_path, os.path.join(QUAR, os.path.basename(e.src_path)))
            print("BLOCKED:", e.src_path, r["matches"])
        else:
            print("ALLOWED:", e.src_path)

obs = Observer()
obs.schedule(Handler(), WATCH)
obs.start()
print("Watching", WATCH, "->", API)
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    obs.stop()
obs.join()
