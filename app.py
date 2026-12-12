from flask import Flask, render_template, request, send_file
import os
import datetime
from file_integrity_checker import walk_and_check_hashes, generate_baseline

app = Flask(__name__)

SECURITY_PASSWORD = os.environ["SECURITY_PASSWORD"]
HASH_FILE = "baseline.txt"
REPORT_FILE = "report.txt"


@app.route("/", methods=["GET", "POST"])
def index():

    result = []
    safe_count = 0
    threat_count = 0
    total_files = 0
    filter_type = "all"

    if request.method == "POST":

        mode = request.form.get("mode")
        directory = request.form.get("directory")
        algorithm = request.form.get("algorithm") or "sha256"
        password = request.form.get("password") or ""
        filter_type = (request.form.get("filter_type") or "all").strip().lower()

        if not os.path.exists(directory):
            result.append({
                "msg": "Directory not found",
                "type": "error",
                "severity": "High",
                "time": "-"
            })
            return render_template("index.html", result=result)

        # ================= BASELINE =================
        if mode == "generate":

            if password != SECURITY_PASSWORD:
                result.append({
                    "msg": "Authentication Failed",
                    "type": "error",
                    "severity": "High",
                    "time": "-"
                })
            else:
                generate_baseline(directory, HASH_FILE, algorithm)
                result.append({
                    "msg": "Baseline Generated Successfully",
                    "type": "success",
                    "severity": "None",
                    "time": "-"
                })

        # ================= CHECK =================
        elif mode == "check":

            raw = walk_and_check_hashes(directory, HASH_FILE, algorithm)

            case_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            with open(REPORT_FILE, "w", encoding="utf-8") as f:

                f.write("=" * 80 + "\n")
                f.write("🛡 FILE INTEGRITY FORENSIC REPORT\n")
                f.write("=" * 80 + "\n\n")

                f.write(f"CASE TIME   : {case_time}\n")
                f.write(f"DIRECTORY   : {directory}\n")
                f.write(f"ALGORITHM   : {algorithm}\n")
                f.write("-" * 80 + "\n\n")

                for item in raw:

                    total_files += 1

                    if item["category"] == "safe":
                        safe_count += 1
                    else:
                        threat_count += 1

    # ✅ FILTER LOGIC (ONLY THIS)
                    if filter_type:

                        if filter_type == "breach":
                            if item["category"] == "safe":
                                continue

                        elif filter_type != "all":
                            if item["category"] != filter_type:
                                continue

                    result.append(item)

    # report writing
                    f.write(f"EVENT     : {item['msg']}\n")
                    f.write(f"SEVERITY  : {item['severity']}\n")
                    f.write(f"TIME      : {item['time']}\n")
                    f.write("-" * 80 + "\n")

                f.write("\n" + "=" * 80 + "\n")
                f.write("SUMMARY\n")
                f.write("=" * 80 + "\n")

                f.write(f"TOTAL FILES : {total_files}\n")
                f.write(f"SAFE FILES  : {safe_count}\n")
                f.write(f"THREATS     : {threat_count}\n")

                if threat_count > 0:
                    f.write("\n⚠ ALERT: SYSTEM COMPROMISED\n")
                else:
                    f.write("\n✅ SYSTEM CLEAN\n")

                f.write("=" * 80 + "\n")

    return render_template(
        "index.html",
        result=result,
        safe_count=safe_count,
        mismatch_count=threat_count,
        total_files=total_files,
        filter_type=filter_type
    )


@app.route("/download")
def download():
    if os.path.exists(REPORT_FILE):
        return send_file(REPORT_FILE, as_attachment=True)
    return "No report found"


if __name__ == "__main__":
    app.run()