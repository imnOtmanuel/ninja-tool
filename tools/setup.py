from setuptools import setup
setup(
    name="ninja-pentest",
    version="0.1.0",
    py_modules=["ninja"],
    entry_points={"console_scripts": ["ninja=ninja:main"]},
)
