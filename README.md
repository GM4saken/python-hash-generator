# python-hash-generator
A Python command-line utility for generating cryptographic hashes from text and files.

## Usage

Hash text:

```console
python hash_generator.py "hello world"
python hash_generator.py "hello world" --algorithm sha512
```

Hash a file:

```console
python hash_generator.py --file path/to/file
python hash_generator.py --file path/to/file -a sha1
```

Hash standard input:

```console
echo hello | python hash_generator.py --stdin
```

The default algorithm is `sha256`. Run `python hash_generator.py --help` to see the supported algorithms.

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
