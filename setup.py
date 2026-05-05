from setuptools import setup, find_packages

setup(
    name="netrecon",
    version="2.0.0",
    description="WiFi & Network Security Testing CLI — College Project",
    author="Ram Kumar",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "typer[all]>=0.9.0",
        "rich>=13.0.0",
        "scapy>=2.5.0",
        "psutil>=5.9.0",
        "InquirerPy>=0.3.4",
        "textual>=0.47.0",
        "python-nmap>=0.7.1",
        "pyshark>=0.6",
        "dpkt>=1.9.8",
        "jinja2>=3.1.0",
        "tinydb>=4.8.0",
        "python-dotenv>=1.0.0",
        "cryptography>=41.0.0",
        "requests>=2.31.0",
        "colorama>=0.4.6",
    ],
    entry_points={
        "console_scripts": [
            "netrecon=netrecon.main:app_entry",
        ],
    },
    python_requires=">=3.9",
    classifiers=[
        "Programming Language :: Python :: 3",
        "Topic :: Security",
        "Environment :: Console",
    ],
)
