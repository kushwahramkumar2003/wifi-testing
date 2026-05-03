from setuptools import setup, find_packages

setup(
    name="netrecon",
    version="1.0.0",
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
