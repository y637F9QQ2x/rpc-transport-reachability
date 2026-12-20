# Third-party material in `tests/fake_binaryninja/`

The `tests/fake_binaryninja/binaryninja/` package is a small stand-in for the Binary Ninja
Python API, written for this project's tests. It reproduces, from the public API, only the
class names, method names, signatures and enumeration values that RPC Transport Reachability
calls, so the tests can run without a licensed Binary Ninja core. No source code is copied
from Binary Ninja; `tests/test_api_conformance.py` checks the stand-in against a real
installation when one is present.

The public Binary Ninja Python API is published by Vector 35 at
https://github.com/Vector35/binaryninja-api under the MIT License:

```
Copyright (c) 2015-2026 Vector 35 Inc

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
```

This project is not affiliated with or endorsed by Vector 35.
