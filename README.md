# NPM Malicious Package Checker

This tool checks your npm project's dependency tree against a known list of malicious packages (IoCs) provided by Wiz Research.

## Setup

1.  Ensure you have Python 3 installed.
2.  No external Python dependencies are required (uses standard library).

## Usage

1.  **Generate the dependency tree JSON:**
    Run the following command in your npm project root:
    ```bash
    npm ls --all --global --json > deps-tree.json
    ```

2.  **Run the checker:**
    Place `check_deps.py` in the same directory (or point to the json file) and run:
    ```bash
    python check_deps.py
    ```
    
    Or specify the path to the JSON file:
    ```bash
    python check_deps.py path/to/deps-tree.json
    ```

### Command Line Options

```text
usage: check_deps.py [-h] [json_file]

positional arguments:
  json_file   Path to the deps-tree.json file (default: deps-tree.json)

options:
  -h, --help  show this help message and exit
```

## How it works

The script fetches the latest malicious package list from [Wiz Research IoCs](https://github.com/wiz-sec-public/wiz-research-iocs) and cross-references it with your `deps-tree.json`. If any matches are found (matching package name and version), it will alert you.
