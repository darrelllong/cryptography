### MD5 / SHA-1 / RIPEMD-160 (legacy)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| md5 | 128 | 461.8 | 4.634 | 50 | 792 | 13.73 | 50 | 800.9 | 2.451 | 50 |
| sha1 | 160 | 169.4 | 0.7584 | 79 | 424.4 | 8.491 | 50 | 471.6 | 3.293 | 50 |
| ripemd160 | 160 | 114.1 | 0.6933 | 51 | 421.9 | 8.491 | 50 | 444.3 | 4.898 | 50 |

### SHA-2 (FIPS 180-4)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha224 | 224 | 161.2 | 1.038 | 50 | 344 | 3.869 | 50 | 386.6 | 3.759 | 50 |
| sha256 | 256 | 160.9 | 1.191 | 50 | 344 | 3.536 | 50 | 387 | 3.527 | 50 |
| sha384 | 384 | 244.7 | 1.537 | 50 | 508.6 | 9.987 | 50 | 611.3 | 9.167 | 50 |
| sha512 | 512 | 243.8 | 1.424 | 100 | 508.6 | 11.66 | 50 | 609.2 | 11.88 | 50 |
| sha512_224 | 224 | 243.3 | 2.611 | 50 | 511.4 | 8.436 | 50 | 610.3 | 11.17 | 50 |
| sha512_256 | 256 | 244.9 | 1.718 | 50 | 507 | 10.39 | 50 | 615.1 | 1.755 | 50 |

### SHA-3 (FIPS 202)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha3_224 | 224 | 282.4 | 2.21 | 50 | 973.7 | 33.07 | 50 | 646.2 | 8.334 | 50 |
| sha3_256 | 256 | 265.2 | 3.861 | 52 | 927.9 | 21.79 | 50 | 609.2 | 26.33 | 50 |
| sha3_384 | 384 | 205.6 | 1.987 | 50 | 706.6 | 15.27 | 50 | 469.7 | 5.065 | 50 |
| sha3_512 | 512 | 143.5 | 0.9694 | 50 | 489.4 | 10.83 | 50 | 326.6 | 2.779 | 50 |

### SHAKE XOFs (FIPS 202; 32-byte squeeze)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| shake128 | xof | 324.3 | 4.077 | 50 | 1116 | 47.79 | 50 | 759.4 | 13.06 | 50 |
| shake256 | xof | 266.4 | 3.845 | 50 | 920 | 24.21 | 50 | 616.7 | 9.419 | 50 |
