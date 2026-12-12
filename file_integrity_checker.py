import os
import hashlib
import time
import logging

# ================= LOGGING =================
BASE_DIR = os.getcwd()
LOG_DIR = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

LOG_FILE = os.path.join(LOG_DIR, "integrity_log.txt")

logger = logging.getLogger("FIM")
logger.setLevel(logging.INFO)

if logger.hasHandlers():
    logger.handlers.clear()

handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(handler)

logger.propagate = False


# ================= HASH =================
def calculate_hash(file_path, algorithm="sha256"):
    try:
        h = hashlib.new(algorithm)
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
        return h.hexdigest()
    except:
        return None


# ================= BASELINE =================
def generate_baseline(directory, output_file, algorithm="sha256"):
    logger.info("\n============================================================")
    logger.info("📁 BASELINE GENERATION STARTED")
    logger.info("============================================================")

    with open(output_file, "w", encoding="utf-8") as f:
        for root, _, files in os.walk(directory):
            for name in files:
                path = os.path.join(root, name)
                h = calculate_hash(path, algorithm)

                if not h:
                    continue

                stat = os.stat(path)
                f.write(f"{path}|{h}|{stat.st_size}|{stat.st_mtime}\n")

                logger.info(f"[BASELINE ADDED] {path}")

    logger.info("✅ BASELINE COMPLETED\n")


# ================= SAFE PARSER (FIXED ERROR) =================
def load_baseline(hash_file):
    baseline = {}

    if not os.path.exists(hash_file):
        return baseline

    with open(hash_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()

            # SAFE CHECK (FIX FOR YOUR ERROR)
            if not line or "|" not in line:
                continue

            parts = line.split("|")

            if len(parts) != 4:
                continue

            path, h, size, mtime = parts
            baseline[path] = h

    return baseline


# ================= INTEGRITY CHECK =================
def walk_and_check_hashes(directory, hash_file, algorithm="sha256"):
    results = []
    baseline = load_baseline(hash_file)

    current_files = set()

    logger.info("\n============================================================")
    logger.info("🔍 INTEGRITY CHECK STARTED")
    logger.info("============================================================")

    for root, _, files in os.walk(directory):
        for name in files:
            path = os.path.join(root, name)
            current_files.add(path)

            current_hash = calculate_hash(path, algorithm)
            stat = os.stat(path)

            if path in baseline:
                if baseline[path] == current_hash:
                    logger.info(f"SAFE: {name}")
                    results.append({
                        "msg": f"Safe: {name}",
                        "type": "success",
                        "category": "safe",
                        "severity": "None",
                        "time": time.ctime(stat.st_mtime)
                    })
                else:
                    logger.warning(f"MODIFIED: {name}")
                    results.append({
                        "msg": f"Modified: {name}",
                        "type": "error",
                        "category": "modified",
                        "severity": "Medium",
                        "time": time.ctime(stat.st_mtime)
                    })
            else:
                logger.warning(f"NEW FILE: {name}")
                results.append({
                    "msg": f"New File: {name}",
                    "type": "error",
                    "category": "new",
                    "severity": "Low",
                    "time": time.ctime(stat.st_mtime)
                })
                
    # Deleted files
    for path in baseline:
        if path not in current_files:
            logger.error(f"DELETED: {os.path.basename(path)}")
            results.append({
                "msg": f"Deleted: {os.path.basename(path)}",
                "type": "error",
                "category": "deleted",
                "severity": "High",
                "time": "-"
            })

    logger.info("✅ SCAN COMPLETED\n")
    logger.info("--------------- SUMMARY ---------------")
    logger.info(f"TOTAL FILES: {len(results)}")
    logger.info("--------------------------------------")

    return results