import subprocess
import sys

print("=" * 50)
print("WELCOME TO CYBERSHIELD")
print("Intelligent Threat Detection System")
print("=" * 50)

modules = [
    "detector.py",
    "auth_detector.py",
    "brute_force_detector.py",
    "network_analyzer.py",
    "port_scan_detector.py",
    "dos_detector.py",
    "unified_report.py"
]

for module in modules:

    print("\nRunning:", module, flush=True)
    print("-" * 50, flush=True)

    result = subprocess.run([sys.executable, module])

    if result.returncode != 0:
        print("Module Execution Failed:", module)
        sys.exit(1)

print("\n" + "=" * 50)
print("CYBERSHIELD SECURITY SCAN FINISHED")
print("=" * 50)