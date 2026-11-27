"""Fallback setuptools script for offline or legacy editable installs."""
from pathlib import Path
from setuptools import setup

_ROOT = Path(__file__).resolve().parent
_README = (_ROOT / "README.md").read_text(encoding="utf-8")

setup(
    name="win-wrap",
    version="0.1.1",
    author="Youssef Osama",
    description="Native, zero-dependency Windows process sandbox inspired by Linux bubblewrap (bwrap).",
    long_description=_README,
    long_description_content_type="text/markdown",
    license="MIT",
    python_requires=">=3.10",
    package_dir={"": "lib"},
    packages=["win_wrap"],
    py_modules=["win_sandbox"],
    install_requires=[],
    entry_points={
        "console_scripts": [
            "win-wrap=win_wrap:cli_main",
            "wwrap=win_wrap:cli_main",
            "win-sandbox=win_sandbox:cli_main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Environment :: Win32 (MS Windows)",
        "Intended Audience :: Developers",
        "Intended Audience :: Science/Research",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: Microsoft :: Windows",
        "Operating System :: Microsoft :: Windows :: Windows 10",
        "Operating System :: Microsoft :: Windows :: Windows 11",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Programming Language :: Python :: 3.15",
        "Topic :: Security",
        "Topic :: System :: Operating System",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
)
