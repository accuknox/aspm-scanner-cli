import glob
import json
import os
import sys

from .api_scan import ApiScan
from .base_module import ModuleException
from .common import WORK_DIR, run_engine
from .web_scan import WebScan


ENGINE_ADDONS = "/zap/plugin"


def remove_insights():
    """This add-on stops the whole scan, without a report, when memory runs high or many logins fail."""
    for path in glob.glob(f"{ENGINE_ADDONS}/insights-*.zap"):
        try:
            os.remove(path)
        except OSError as e:
            print(f"[WARN] A long scan may stop early: cannot remove {os.path.basename(path)} ({e.strerror})", flush=True)


def main():
    settings = json.load(sys.stdin)
    remove_insights()
    os.makedirs(WORK_DIR, exist_ok=True)
    if settings["kind"] == "plan":  # the user's own; it writes its report itself
        sys.exit(run_engine(["zap.sh", "-cmd", "-autorun", settings["plan"]], lambda line: print(line, end="", flush=True)))
    scan = (ApiScan if settings["kind"] == "api" else WebScan)(**settings)
    try:
        scan.run()
    except ModuleException as e:
        print(f"[ERROR] {e}", flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
