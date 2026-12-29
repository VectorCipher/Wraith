# Wraith offline preview

Extract the ZIP into an empty directory. Use a new virtual environment with
Python 3.10 or 3.11. Installing dependencies requires a package source.

~~~sh
python -m pip install -r requirements.txt
python offline.py --version
python offline.py --help
python offline.py demo --json
~~~

The demo uses temporary data. Choose a disposable OS account or separate
catalog and profile paths for persistent tests. Use WRAITH_CATALOG_PATH and
WRAITH_PROFILES_PATH to set those files. Set WRAITH_HEADLESS=1 to enforce
Local Lock without interactive prompts. The default is unlocked.

The archive contains offline inventory and catalog commands only. Provider
availability is unchecked. The optional desktop vault backend is excluded.
Do not use real secrets in preview tests. Do not paste keys into arguments.
The checksums detect file changes but do not authenticate the publisher.
