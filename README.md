# Python-hash-generator
A Python command-line utility for generating cryptographic hashes from text and files.

## Installation

Install the latest version from GitHub:

```console
python -m pip install git+https://github.com/GM4saken/python-hash-generator.git
```

Or, from a local clone of this repository:

```console
python -m pip install .
```

After installation, run the `hash-generator` command:

```console
hash-generator "hello world"
```

## Usage

Hash text:

```console
hash-generator "hello world"
hash-generator "hello world" --algorithm sha512
hash-generator "hello world" --algorithm shake_256 --digest-size 48
```

Hash a file:

```console
hash-generator --file path/to/file
hash-generator --file path/to/file -a sha1
```

Hash standard input:

```console
echo hello | hash-generator --stdin
```

The default algorithm is `sha256`. Run `hash-generator --help` to see the supported algorithms.
For SHAKE algorithms, `--digest-size` sets the output length in bytes (default: 32). MD5 and SHA-1 are included for legacy compatibility, but are not recommended where collision resistance matters. Do not use this utility for password storage; use a dedicated password-hashing algorithm such as Argon2, scrypt, or bcrypt.

## Python API

```python
from hash_generator import hash_bytes, hash_file, hash_text

print(hash_text("hello"))
print(hash_file("path/to/file", "sha512"))
print(hash_bytes(b"hello", "md5"))
```

## Tests

```console
python -m unittest -v
```

## ⚠️ Disclaimer
This tool is intended for educational purposes, and security research. 


## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
