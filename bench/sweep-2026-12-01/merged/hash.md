### MD5 / SHA-1 / RIPEMD-160 (legacy)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| md5 | 128 | 460 | 7.264 | 50 | 800.4 | 1.541 | 50 | 799.1 | 4.94 | 50 |
| sha1 | 160 | 168.6 | 0.926 | 90 | 425.1 | 6.475 | 50 | 471.1 | 4.189 | 50 |
| ripemd160 | 160 | 114.6 | 0.6127 | 50 | 426.2 | 5.488 | 50 | 397 | 6.526 | 50 |

### SHA-2 (FIPS 180-4)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha224 | 224 | 160.5 | 1.181 | 50 | 342.5 | 4.272 | 50 | 388.2 | 2.204 | 50 |
| sha256 | 256 | 160.9 | 1.061 | 50 | 343.4 | 3.04 | 50 | 386.6 | 3.714 | 50 |
| sha384 | 384 | 243.7 | 1.271 | 189 | 508.8 | 8.589 | 50 | 611.9 | 6.946 | 50 |
| sha512 | 512 | 244.3 | 1.913 | 53 | 506.6 | 10.34 | 50 | 615.1 | 1.527 | 50 |
| sha512_224 | 224 | 244.1 | 1.387 | 115 | 508.6 | 8.229 | 50 | 611.2 | 9.003 | 50 |
| sha512_256 | 256 | 243.9 | 1.311 | 100 | 512.1 | 6.471 | 50 | 610.1 | 11.06 | 50 |

### SHA-3 (FIPS 202)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha3_224 | 224 | 281.9 | 3.478 | 50 | 960 | 30.53 | 50 | 646.9 | 5.613 | 50 |
| sha3_256 | 256 | 267.1 | 2.314 | 50 | 919.1 | 17.97 | 53 | 618.1 | 5.337 | 50 |
| sha3_384 | 384 | 205.5 | 1.91 | 50 | 694.7 | 18.63 | 50 | 470.7 | 3.428 | 50 |
| sha3_512 | 512 | 143.4 | 0.787 | 50 | 492 | 5.802 | 50 | 325.9 | 2.854 | 50 |

### SHAKE XOFs (FIPS 202; 32-byte squeeze)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| shake128 | xof | 325.1 | 3.71 | 50 | 1143 | 7.363 | 50 | 760.7 | 13.17 | 50 |
| shake256 | xof | 266.3 | 3.063 | 50 | 918.5 | 22.03 | 50 | 617.7 | 3.865 | 50 |
