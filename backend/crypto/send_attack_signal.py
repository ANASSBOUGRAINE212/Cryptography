import argparse
from pathlib import Path

signal_file = Path(__file__).with_name("attack_signal.txt")
parser = argparse.ArgumentParser(description="Send a demo threat-level signal to CryptoShield.")
parser.add_argument("severity", choices=("normal", "mild", "severe"), nargs="?", default="mild")
severity_codes = {"normal": "0", "mild": "1", "severe": "2"}
args = parser.parse_args()
signal_file.write_text(severity_codes[args.severity], encoding="utf-8")
print(f"Demo {args.severity} threat signal sent to the running encryption system.")
