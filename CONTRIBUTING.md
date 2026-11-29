# Contributing

Contributions should preserve model and vendor neutrality.

Before proposing a contract-field change:

1. describe the interoperability problem;
2. show at least two independent implementations or providers that need it;
3. include valid and invalid examples;
4. add conformance tests;
5. document security and privacy effects.

Run the test suite with:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

