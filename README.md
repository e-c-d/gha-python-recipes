# gha-python-recipes
Build scripts for Python-compatible libraries: freerdp and sqlcipher

## Publishing

Each workflow publishes its wheel to PyPI only when its matching package-version tag is pushed:

- `binario-freerdp-3.15.0`
- `binario-sqlcipher-4.9.0`
- `binario-stoken-bfasst-1.1.0`

Configure a PyPI Trusted Publisher for each project with owner `e-c-d`, repository
`gha-python-recipes`, its corresponding workflow file (`freerdp.yml`, `sqlcipher.yml`, or
`stoken_bfasst.yml`), and the `pypi` environment. The publish job uses OIDC and PyPI's signed
attestations; API tokens are not required. The SLSA provenance is generated as a separate
workflow artifact for the wheel.
