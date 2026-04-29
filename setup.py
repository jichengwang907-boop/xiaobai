from setuptools import setup, find_packages

setup(
    name="cat-agent",
    version="0.1.0",
    description="Context-Aware Terminal Agent — memory, risk prediction, adaptive permissions",
    packages=find_packages(),
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "cat-agent=cat_agent.cli:main",
        ],
    },
)
