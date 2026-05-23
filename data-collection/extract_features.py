"""
Feature Extraction Pipeline — Volatility3 Memory Forensics
===========================================================
Extracts behavioral features from memory dumps using Volatility3 plugins.
Outputs a structured dataset.csv for ML model training.

Usage:
    python extract_features.py --dump-dir ./dumps --output dataset.csv
"""

import subprocess
import json
import os
import csv
import argparse
import sys
from datetime import datetime

VOLATILITY = "vol"

PLUGINS = [
    "windows.pslist",
    "windows.pstree",
    "windows.dlllist",
    "windows.malfind",
    "windows.netstat",
    "windows.cmdline",
    "windows.handles",
    "windows.svcscan",
]

KNOWN_GOOD_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe",
    "fontdrvhost.exe", "winlogon.exe", "dwm.exe", "explorer.exe",
    "taskmgr.exe", "cmd.exe", "powershell.exe", "conhost.exe",
    "runtimebroker.exe", "searchui.exe", "shellexperiencehost.exe",
    "sihost.exe", "taskhostw.exe", "ctfmon.exe", "dllhost.exe",
    "wmiprvse.exe", "spoolsv.exe", "msdtc.exe", "searchindexer.exe",
    "securityhealthservice.exe", "sgrmbroker.exe", "uhssvc.exe",
    "mpcmdrun.exe", "msmpeng.exe", "nissrv.exe",
}


def run_plugin(dump_path: str, plugin: str) -> list:
    """Execute a Volatility3 plugin and return parsed JSON output."""
    cmd = [VOLATILITY, "-f", dump_path, plugin, "--output=json"]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=180
        )
        return json.loads(result.stdout)
    except (json.JSONDecodeError, subprocess.TimeoutExpired) as e:
        print(f"  ⚠ Plugin {plugin} failed: {e}")
        return []


def extract_features(dump_path: str, label: int, family: str) -> dict:
    """Extract all behavioral features from a single memory dump."""
    features = {
        "file": os.path.basename(dump_path),
        "label": label,
        "family": family,
        "timestamp": datetime.now().isoformat(),
    }

    print(f"  → Running pslist...")
    procs = run_plugin(dump_path, "windows.pslist")
    features["process_count"] = len(procs)
    features["unknown_process_count"] = sum(
        1 for p in procs
        if p.get("ImageFileName", "").lower() not in KNOWN_GOOD_PROCESSES
    )

    # Suspicious parent-child relationships
    print(f"  → Running pstree...")
    pstree = run_plugin(dump_path, "windows.pstree")
    features["orphan_process_count"] = sum(
        1 for p in pstree if p.get("PPID", 0) == 0 and
        p.get("ImageFileName", "").lower() != "system"
    )

    # Malfind — RWX memory regions (code injection indicator)
    print(f"  → Running malfind...")
    malfind = run_plugin(dump_path, "windows.malfind")
    features["rwx_region_count"] = len(malfind)
    features["suspicious_pe_in_memory"] = sum(
        1 for m in malfind
        if "MZ" in str(m.get("Hexdump", ""))
    )

    # Network connections from volatile memory
    print(f"  → Running netstat...")
    netstat = run_plugin(dump_path, "windows.netstat")
    features["network_connection_count"] = len(netstat)
    features["established_connections"] = sum(
        1 for n in netstat
        if n.get("State", "") == "ESTABLISHED"
    )
    features["listening_ports"] = sum(
        1 for n in netstat
        if n.get("State", "") == "LISTENING"
    )

    # DLL analysis
    print(f"  → Running dlllist...")
    dlllist = run_plugin(dump_path, "windows.dlllist")
    features["total_dlls"] = len(dlllist)
    features["non_system_dlls"] = sum(
        1 for d in dlllist
        if not str(d.get("Path", "")).lower().startswith("c:\\windows")
    )

    # Handle count — malware often opens excessive handles
    print(f"  → Running handles...")
    handles = run_plugin(dump_path, "windows.handles")
    features["total_handles"] = len(handles)

    # Service analysis
    print(f"  → Running svcscan...")
    svcscan = run_plugin(dump_path, "windows.svcscan")
    features["service_count"] = len(svcscan)

    # Command line analysis
    print(f"  → Running cmdline...")
    cmdline = run_plugin(dump_path, "windows.cmdline")
    features["processes_with_cmdline"] = len(cmdline)
    features["suspicious_cmdline"] = sum(
        1 for c in cmdline
        if any(kw in str(c.get("Args", "")).lower()
               for kw in ["powershell", "cmd /c", "wscript", "cscript",
                          "mshta", "regsvr32", "rundll32", "certutil",
                          "-enc", "-encodedcommand", "downloadstring",
                          "invoke-expression", "iex"])
    )

    return features


def main():
    parser = argparse.ArgumentParser(
        description="Extract forensic features from memory dumps"
    )
    parser.add_argument(
        "--dump-dir", default="./dumps",
        help="Directory containing .dmp files"
    )
    parser.add_argument(
        "--output", default="dataset.csv",
        help="Output CSV file path"
    )
    args = parser.parse_args()

    if not os.path.isdir(args.dump_dir):
        print(f"❌ Dump directory not found: {args.dump_dir}")
        print("   Create the directory and add .dmp files first.")
        sys.exit(1)

    dump_files = [f for f in os.listdir(args.dump_dir) if f.endswith(".dmp")]
    if not dump_files:
        print(f"❌ No .dmp files found in {args.dump_dir}")
        sys.exit(1)

    print(f"🔬 Found {len(dump_files)} dump files")
    print(f"{'='*60}")

    results = []
    for i, fname in enumerate(sorted(dump_files), 1):
        parts = fname.replace(".dmp", "").split("_")
        family = parts[0]
        label = 0 if family == "clean" else 1

        print(f"\n[{i}/{len(dump_files)}] Processing: {fname}")
        print(f"  Family: {family} | Label: {'MALWARE' if label else 'CLEAN'}")

        features = extract_features(
            os.path.join(args.dump_dir, fname), label, family
        )
        results.append(features)

    # Save dataset
    if results:
        with open(args.output, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=results[0].keys())
            writer.writeheader()
            writer.writerows(results)

        print(f"\n{'='*60}")
        print(f"✅ Done! {len(results)} samples → {args.output}")

        # Quick summary
        clean = sum(1 for r in results if r["label"] == 0)
        malware = sum(1 for r in results if r["label"] == 1)
        print(f"   Clean: {clean} | Malware: {malware}")
    else:
        print("❌ No results to save.")


if __name__ == "__main__":
    main()
