import json
import csv
import sys
import urllib.request
import argparse
from typing import Dict, List, Set, Optional

# URL of the CSV file containing malicious packages
CSV_URL = "https://raw.githubusercontent.com/wiz-sec-public/wiz-research-iocs/main/reports/shai-hulud-2-packages.csv"

def fetch_bad_packages(url: str) -> Dict[str, List[str]]:
    """
    Fetches the CSV from the URL and parses it into a dictionary.
    Returns:
        Dict[package_name, List[versions]]
        If versions list is empty, it means ALL versions are considered bad (or unspecified).
    """
    print(f"Fetching IoCs from {url}...")
    try:
        with urllib.request.urlopen(url) as response:
            content = response.read().decode('utf-8')
    except Exception as e:
        print(f"Error fetching CSV: {e}")
        sys.exit(1)

    bad_packages = {}
    reader = csv.DictReader(content.splitlines())
    
    for row in reader:
        pkg = row.get('Package')
        ver_spec = row.get('Version')
        
        if not pkg:
            continue
            
        versions = []
        if ver_spec:
            # Handle "0.0.7 || = 0.0.8" style
            # Remove '=' and whitespace, split by '||'
            parts = ver_spec.split('||')
            for part in parts:
                clean_ver = part.replace('=', '').strip()
                if clean_ver:
                    versions.append(clean_ver)
        
        bad_packages[pkg] = versions
        
    print(f"Loaded {len(bad_packages)} malicious package signatures.")
    return bad_packages

def find_bad_packages(deps_tree: Dict, bad_packages: Dict[str, List[str]]) -> List[str]:
    """
    Traverses the dependency tree and finds matches against bad_packages.
    Returns a list of warning messages.
    """
    findings = []
    visited = set() # To avoid infinite loops if there are circular deps (though npm json usually is a tree)

    def traverse(node: Dict, path: str = ""):
        dependencies = node.get('dependencies', {})
        if not dependencies:
            return

        for pkg_name, pkg_info in dependencies.items():
            # Construct path for reporting
            current_path = f"{path} > {pkg_name}" if path else pkg_name
            
            # Check if this package is in our bad list
            if pkg_name in bad_packages:
                bad_versions = bad_packages[pkg_name]
                installed_version = pkg_info.get('version')
                
                is_match = False
                if not bad_versions:
                    # No specific version listed, assume all are bad
                    is_match = True
                elif installed_version in bad_versions:
                    is_match = True
                
                if is_match:
                    findings.append(
                        f"MATCH FOUND: {pkg_name}@{installed_version} (Path: {current_path})"
                    )

            # Recurse
            traverse(pkg_info, current_path)

    traverse(deps_tree)
    return findings

def main():
    parser = argparse.ArgumentParser(description="Check npm deps-tree.json against malicious package list.")
    parser.add_argument("json_file", nargs="?", default="deps-tree.json", help="Path to the deps-tree.json file")
    args = parser.parse_args()

    try:
        with open(args.json_file, 'r', encoding='utf-8') as f:
            deps_tree = json.load(f)
    except FileNotFoundError:
        print(f"Error: File '{args.json_file}' not found.")
        sys.exit(1)
    except json.JSONDecodeError:
        print(f"Error: Failed to decode JSON from '{args.json_file}'.")
        sys.exit(1)

    bad_packages = fetch_bad_packages(CSV_URL)
    findings = find_bad_packages(deps_tree, bad_packages)

    if findings:
        print("\nWARNING: MALICIOUS PACKAGES DETECTED!")
        for finding in findings:
            print(finding)
        sys.exit(1) # Exit with error code if found
    else:
        print("\nNo malicious packages found in the dependency tree.")
        sys.exit(0)

if __name__ == "__main__":
    main()
