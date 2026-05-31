"""Setup script for Quantum EDR."""
from setuptools import setup, find_packages

setup(
    name="quantum-edr",
    version="1.0.0",
    description="Quantum-Enhanced Endpoint Detection and Response System",
    packages=find_packages(exclude=["tests*", "data*", "reports*", "artifacts*"]),
    python_requires=">=3.10",
    install_requires=[
        "scikit-learn>=1.3.0",
        "numpy>=1.24.0",
        "pandas>=2.0.0",
        "joblib>=1.3.0",
        "scipy>=1.11.0",
        "imbalanced-learn>=0.11.0",
        "qiskit>=1.0.0",
        "qiskit-machine-learning>=0.7.0",
        "qiskit-aer>=0.13.0",
        "matplotlib>=3.7.0",
        "seaborn>=0.12.0",
        "elasticsearch>=8.0.0",
        "psutil>=5.9.0",
        "pyyaml>=6.0.0",
        "PyQt6>=6.5.0",
        "cryptography>=41.0.0",
        "requests>=2.31.0",
        "tqdm>=4.65.0",
    ],
    entry_points={
        "console_scripts": [
            "quantum-edr-agent=agent.endpoint_agent:main",
            "quantum-edr-train=training.train_models:main",
            "quantum-edr-ui=desktop_app.main:main",
        ],
    },
)
