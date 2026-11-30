"""Extract text from a PDF."""
import subprocess
import sys


def main(path):
    out = subprocess.run(["pdftotext", path, "-"], capture_output=True, text=True)
    print(out.stdout)


if __name__ == "__main__":
    main(sys.argv[1])
