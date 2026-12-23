# CGuard

C++ research implementation for *CGuard: Practical Compromised Credential Guardian*. The three protocols let a client check whether a credential appears in a server's database using the privacy-preserving lookup constructions described in the paper. The benchmark drivers generate synthetic data.

| Paper | Implementation | Executable |
| --- | --- | --- |
| §3 CGuard-KPIR | `CGuard_OPRF/` | `cguard_kpir` |
| §4 CGuard-POLY | `CGuard_POLY/` | `cguard_poly` |
| §5 CGuard-AMS | `CGuard_AMS/` | `cguard_ams` |

`CGuard_POLY/CGuard_POLY_update_bench.cpp` benchmarks the database updates in §6.3. KPIR and POLY use their respective ZipPIR backends and share the Paillier implementation under `common/`. AMS uses Microsoft SEAL for response packing.

## Build on Windows x64

Use Visual Studio 2022 with the Desktop development with C++ workload, CMake 3.21 or later, vcpkg, and 64-bit CPython on your `PATH`. The verified build used CPython 3.13, NumPy 2.5, OpenSSL 3.6, and Microsoft SEAL 4.3.

Run the following from the project directory in PowerShell. Set `$vcpkgRoot` to the directory of your vcpkg checkout.

```powershell
$vcpkgRoot = "C:/path/to/vcpkg"
& "$vcpkgRoot/vcpkg.exe" install openssl:x64-windows seal:x64-windows
python -m pip install numpy
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 `
  "-DCMAKE_TOOLCHAIN_FILE=$vcpkgRoot/scripts/buildsystems/vcpkg.cmake" `
  "-DPython3_EXECUTABLE=$((Get-Command python).Source)"
cmake --build build --config Release --parallel
```

The default build enables AVX2. Add `-DCGUARD_AVX2=OFF` when configuring for an x64 CPU without AVX2.

## Verify and benchmark

```powershell
ctest --test-dir build -C Release --output-on-failure
```

The quick checks use 64 synthetic records. Each protocol checks a credential that is present and one that is absent, using both parameter variants in the source. CTest runs the POLY simulation before the update check so that the update check can read its cached setup.

To run the full benchmark drivers, use the following commands from the same working directory. Run POLY before its update benchmark.

```powershell
.\build\Release\cguard_kpir.exe
.\build\Release\cguard_poly.exe
.\build\Release\cguard_ams.exe
.\build\Release\cguard_poly_update.exe
```

The full drivers use database sizes from 2¹⁶ to 2²². Setup writes reusable state under `.cguard-cache/` in the working directory. The update benchmark writes `CGuard_POLY_update_results.csv` there as well. Each executable accepts `--quick` to select the smaller benchmark.
