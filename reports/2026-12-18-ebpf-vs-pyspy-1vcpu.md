# Benchmark — OpenTelemetry eBPF Profiler vs Pyroscope (`py-spy`) sur 1 vCPU

> 🇬🇧 [English version available here](./2026-12-18-ebpf-vs-pyspy-1vcpu.en.md)  
> **Axe technique** : *Observability Engineering for Resource-Constrained Environments*  
> **Statut du signal OTel Profiles** : Expérimental / Alpha (`--feature-gates=+service.profilesSupport`). Les résultats ci-dessous reflètent uniquement les versions exactes épinglées et les conditions de mesure décrites.

---

## 1. Résumé exécutif

Sur un workload réel d'inférence biométrique Python + ONNX Runtime (`ai-inference-bench`, bridé à **1,0 vCPU / 1 536 MiB**, 5 répétitions alternées, `1 810 / 1 810` requêtes **`HTTP 200`**, `0,00 %` d'erreur) :

* **Coût du Collector `otelcol-ebpf-profiler` (20 Hz)** : **`0,034 vCPU`** médian et **`64,3 MiB`** de mémoire anonyme (`165,3 MiB` `memory.current`) sous charge (~0,56 % d'un hôte 6 vCPU). Aucun surcoût significatif n'est observé sur le CPU de l'application au repos par rapport à la baseline (`0,0079` vs `0,0076 vCPU`).
* **Coût de `py-spy` (10 Hz)** : le CPU au repos dans le conteneur applicatif passe de `0,0076` à **`0,0381 vCPU`** (×5 par rapport à la baseline, coût porté à l'intérieur du quota du conteneur).
* **Ratio de couverture CPU apparente du flamegraph par rapport au CPU cgroup (`SelectMergeStacktraces`)** :
  * **`py-spy` (10 Hz)** : **`98,5 %`** en médiane (`[85,1 % .. 101,4 %]`), avec une répartition stable (`Session.run` ≈ `86,0 %` du `self` time).
  * **`otelcol-ebpf-profiler` (20 Hz)** : **`16,8 %`** en médiane (`[9,8 % .. 19,1 %]`), avec une variabilité plus élevée (`Session.run` entre `23,0 %` et `46,0 %`).

**Conclusion** : `otelcol-ebpf-profiler` présente un intérêt opérationnel pour l'observabilité système à faible coût (`0,034 vCPU`), mais sa restitution dans le flamegraph Pyroscope (`SelectMergeStacktraces` = `16,8 %`) reste partielle sur ce workload IA. L'investigation approfondie (Section 6) montre que **les samples ne sont pas perdus à la collecte** (`SelectMergeProfile` restitue **`92,6 %`** du CPU cgroup sur `S2_run1`), mais que **`46,30 s`** (`318` samples) tombent dans une zone de `240 884` octets des noyaux assembleur MLAS d'`onnxruntime 1.32.0` dépourvue de FDE `.eh_frame` (profondeur de pile = `1`, aucune frame nommée). Voir le dossier technique reproductible : [2026-12-18-upstream-onnxruntime-mlas-cfi.en.md](./2026-12-18-upstream-onnxruntime-mlas-cfi.en.md).

---

## 2. Environnement & Versions exactes (Reproductibilité)

| Élément | Valeur mesurée |
| :--- | :--- |
| Campagne alternée (5 rounds) | `results/20261218T202648Z` (2026-12-18 20:26Z $\rightarrow$ 21:40Z) |
| OS / Noyau Linux / Virtualisation | `Ubuntu 24.04.5 LTS` / `6.8.0-147-generic` / `kvm` (6 vCPU hôte) |
| Cgroup / BTF | `cgroup2fs` / `/sys/kernel/btf/vmlinux` (5,9 Mo) |
| Paramètres noyau | `perf_event_paranoid=4`, `unprivileged_bpf_disabled=2` |
| Conteneur cible (`ai-inference-bench`) | `1,0 vCPU` (`cpu.max = 100000 100000`), `1 536 MiB`, `ORT_NUM_THREADS=1`, `AI_INFERENCE_WORKERS=1` |
| Image applicative + ID | `ai-inference:bench` (`sha256:60e7e6d605e545ea3fcd47b3672fddcc8208e6b28739d5dc4347a79893ba7b90`) |
| Runtime applicatif | `Python 3.11.18`, `onnxruntime 1.32.0`, `insightface 2.1` (`SCRFD` + `ArcFace`) |
| Image OTel eBPF Profiler + Digest | `ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector-ebpf-profiler:0.167.0@sha256:03ac5a8e7efb99236b110e52327d5c3c43b789f3e67d7505fb7c0c68f15bc7d1` |
| Backend Pyroscope local (`pyroscope_bench`) | `grafana/pyroscope@sha256:ffa320ec820b7d0b3c4f043d50c322172a7efad3c66a2eb3e2b3d18b9f58ecbd` (port `4040`) |
| Générateur de charge (`k6_bench`) | `grafana/k6:0.55.0` (conteneur distinct, quota séparé `1,0 vCPU`, `constant-arrival-rate` = `1 req/s`) |
| Fixture métier | `test-face-189kb.jpg` (189 Ko, pipeline complet Decode $\rightarrow$ SCRFD $\rightarrow$ ArcFace $\rightarrow$ Qdrant $\rightarrow$ `HTTP 200`) |
| Conditions applicatives communes | `OTEL_ENABLED=true` identique sur S0, S1 et S2 ; assertions bloquantes vérifiant le statut réel de `py-spy` et d'`otel_ebpf_bench` |
| Ordre alterné (5 rounds) | `(S0 S1 S2)`, `(S1 S2 S0)`, `(S2 S0 S1)`, `(S0 S2 S1)`, `(S1 S0 S2)` |

---

## 3. Diagnostic préliminaire ELF (`inspect_elf.py`)

| Binaire (`ai-inference:bench`) | Taille | `.eh_frame` | `.symtab` | `.dynsym` | `GNU Build ID` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/usr/local/bin/python3.11` | 0,01 Mo | Oui | Absent (`stripped`) | Oui | `76f161ca2471116c3f7a6a0e0b484d881e7702fd` |
| `libonnxruntime.so.1.32.0` | 33,21 Mo | Oui (2,04 Mo) | Absent (`stripped`) | Oui (12,7 Ko) | `24b020772edfb83932830b45372818cad4ec179e` |
| `onnxruntime_pybind11_state...so` | 34,92 Mo | Oui (2,20 Mo) | Absent (`stripped`) | Oui (18,0 Ko) | `eaa6189d5b71bd0dc3c7c8cbbf2b50691a31c4f6` |

*(Diagnostic préliminaire uniquement : la présence de `.eh_frame` permet l'unwinding natif sans frame pointers, tandis que l'absence de `.symtab` / `.debug_info` indique que la symbolication locale des fonctions C++ internes est limitée.)*

---

## 4. Résultats quantitatifs (Médiane sur `n = 5` runs alternés)

> **Définitions exactes des métriques cgroup v2 :**
> * **CPU moyen (`vCPU`)** : `Δusage_usec / (wall_sec × 10⁶)`.
> * **Throttling (%)** : `Δnr_throttled / Δnr_periods × 100` ; **temps throttled (ms)** : `Δthrottled_usec / 1000`.
> * **Mémoire** : `memory.current` (total comptabilisé dans le cgroup, incluant le cache de fichiers) et `memory.stat[anon]` (mémoire anonyme) — **non assimilés au `VmRSS` processus**.

### 4.1 Phase A — Repos (60 s, 0 req/s)

| Scénario | CPU `ai-inference-bench` (vCPU) | CPU `otel_ebpf_bench` (vCPU) | App `mem_current` / `anon` (MiB) | Collector `mem_current` / `anon` (MiB) | `system.slice` (vCPU / thr) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S0 — Baseline** | `0,0076` `[0,0067..0,0125]` | — | `592,5` / `558,4` | — | `1,011` / `0,00 %` |
| **S1 — `py-spy` (10 Hz)** | **`0,0381`** `[0,0308..0,0447]` | — | `593,7` / `559,4` | — | `1,184` / `0,00 %` |
| **S2 — OTel eBPF (20 Hz)** | `0,0079` `[0,0070..0,0095]` | **`0,0340`** `[0,0272..0,0449]` | `590,5` / `557,1` | `156,2` / **`56,4`** | `1,085` / `0,00 %` |

### 4.2 Phase B — Charge soutenue (120 s @ 1 req/s, 100 % `HTTP 200`)

| Scénario | CPU app (vCPU) | CPU Collector (vCPU) | Throttling app (`nr_throttled/nr_periods` · ms) | P50 (ms) | P95 (ms) | P99 (ms) | `system.slice` (vCPU) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **S0 — Baseline** | `0,5518` `[0,529..0,614]` | — | `20,26 %` · `2 759 ms` | `528,6` | `884,4` | `1 374,5` | `1,762` (`0,00 %` thr) |
| **S1 — `py-spy` (10 Hz)** | `0,5614` `[0,538..0,641]` | — | `32,89 %` · `2 864 ms` | `530,0` | `842,7` | `1 076,8` | `1,661` (`0,00 %` thr) |
| **S2 — OTel eBPF (20 Hz)** | `0,5160` `[0,502..0,547]` | **`0,0337`** `[0,027..0,037]` | `15,39 %` · `743 ms` | `500,7` | `733,5` | `886,3` | `1,643` (`0,00 %` thr) |

* **Précaution d'interprétation** : la légère baisse du CPU applicatif observée en S2 (`0,5160` vs `0,5518 vCPU`) et les écarts de throttling (`20,26 %` / `32,89 %` / `15,39 %`) ne permettent pas d'affirmer que l'eBPF réduit le CPU ni que le profiler est la seule cause des écarts de throttling, compte tenu de la variabilité résiduelle de l'hôte partagé (`system.slice` entre `1,55` et `2,17 vCPU`, et 1 pic isolé > 3 s sur `S0_run3` et `S1_run4`).

---

## 5. Qualité & Couverture des profils dans Pyroscope (`SelectMergeStacktraces`, par run)

### 5.1 Comparaison S1 (`py-spy` 10 Hz) vs S2 (`otelcol-ebpf-profiler` 20 Hz)

| Run | S1 : CPU flamegraph / cgroup (`Ratio apparent`) | S1 : `Session.run` (`self`) | S2 : CPU flamegraph / cgroup (`Ratio apparent`) | S2 : `Session.run` (`self`) |
| :--- | :--- | :--- | :--- | :--- |
| Run 1 | `65,60 s / 65,73 s` (**99,8 %**) | `85,8 %` | `9,90 s / 61,84 s` (**16,0 %**) | `27,8 %` |
| Run 2 | `66,40 s / 68,92 s` (**96,3 %**) | `86,6 %` | `10,70 s / 63,81 s` (**16,8 %**) | `28,5 %` |
| Run 3 | `69,90 s / 70,95 s` (**98,5 %**) | `86,0 %` | `6,20 s / 63,08 s` (**9,8 %**) | `46,0 %` |
| Run 4 | `80,20 s / 79,09 s` (**101,4 %**) | `86,7 %` | `12,25 s / 64,08 s` (**19,1 %**) | `31,0 %` |
| Run 5 | `56,50 s / 66,37 s` (**85,1 %**) | `89,6 %` | `11,95 s / 67,68 s` (**17,7 %**) | `23,0 %` |
| **Médiane** | **`98,5 %`** | **`86,0 %`** | **`16,8 %`** | **`28,5 %`** |

### 5.2 Deltas exacts `:8888/metrics` du Collector (S2, hôte entier)

| Phase (médiane 5 runs) | `sent_profile_samples` | `bpf_native_frames` | `bpf_python_frames` | `stack_delta_invalid` | `wrong_text_section` | `empty_stack` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Idle (60 s)** | `1 176` | `14 713` | `3 088` | `299` | `242` | `11` |
| **Load (120 s)** | `3 527` | `36 362` | `8 560` | `1 416` | `497` | `19` |

* **Limites des compteurs** : ces compteurs couvrent **tout l'hôte** (`--pid=host`), pas uniquement `ai-inference-bench`. Les compteurs `stack_delta_invalid` et `wrong_text_section` sont des compteurs de diagnostic d'unwinding, **pas** un décompte direct des samples perdus. Aucun compteur de perte sur le perf ringbuffer n'est exposé sur `:8888/metrics` en `v0.167.0` (pertes perf ringbuffer **non mesurables**).

---

## 6. Investigation approfondie : pourquoi le flamegraph eBPF ne restitue que `16,0 %`–`16,8 %` du CPU cgroup (cas `S2_run1`)

> Dossier technique complet et reproductible (en anglais, prêt pour discussion amont) : [2026-12-18-upstream-onnxruntime-mlas-cfi.en.md](./2026-12-18-upstream-onnxruntime-mlas-cfi.en.md).

### 6.1 Le `pprof` brut (`SelectMergeProfile`) restitue `92,6 %` du CPU cgroup

Sur `S2_run1` (`2026-12-18T20:37:18Z` $\rightarrow$ `20:39:21Z`), la comparaison entre le cgroup et les deux endpoints Pyroscope montre que **les samples CPU sont bien présents dans le profil brut** :

| Source de mesure (`S2_run1`) | CPU restitué | Ratio vs cgroup | Détail |
| :--- | :---: | :---: | :--- |
| Cgroup v2 `ai-inference-bench` (`cpu.stat`) | `61,84 s` | `100,0 %` | Référence noyau |
| Pyroscope `SelectMergeProfile` (`pprof` brut) | **`57,25 s`** | **`92,6 %`** | `164` samples nommés (`9,90 s`) + `339` samples sans frame nommée (`47,35 s`, dont `46,30 s` sur `onnxruntime_pybind11_state...so` et `1,05 s` sur `cv2.abi3.so`) |
| Pyroscope `SelectMergeStacktraces` (flamegraph) | **`9,90 s`** | **`16,0 %`** | Correspond exactement aux `164` samples contenant au moins une frame nommée (`17,3 %` du `pprof` brut) |

Tous les `339 / 339` samples sans frame nommée possèdent une adresse PC valide dans le segment exécutable `PT_LOAD[1]`, un `Mapping` ELF valide et un `GNU Build ID` exact (`eaa6189d5b71bd0dc3c7c8cbbf2b50691a31c4f6` pour ONNX Runtime), mais `lines = []` (`.symtab` absente) et une profondeur de pile égale à `1`.

### 6.2 Séparation parfaite FDE / profondeur de pile (vérification indépendante GNU `readelf`)

En croisant les **351 samples** dont la feuille appartient à `onnxruntime_pybind11_state.cpython-311-x86_64-linux-gnu.so` (`SHA-256: f31fb5f25aea85032805e0722c07a41443a23c8b612c7238dbea3cf67e9042ba`) avec les **`44 186` FDE** extraites indépendamment par `readelf --wide --debug-dump=frames-interp` (convention `[pc_start, pc_end)`) :

| État du sample ONNX (`S2_run1`) | Couverture FDE (`readelf`) | Samples | Poids CPU | Profondeur de pile (`stack_depth`) |
| :--- | :---: | :---: | :---: | :---: |
| **`UNNAMED`** | **`NO_FDE`** | **318** | **`46,300 s`** | **`min = 1, max = 1`** *(100 % profondeur 1)* |
| **`UNNAMED`** | `FDE` | **0** | `0,000 s` | — |
| **`NAMED`** | **`FDE`** | **33** | **`2,700 s`** | **`min = 35, max = 43`** *(déroulés jusqu'à `Session.run`)* |
| **`NAMED`** | `NO_FDE` | **0** | `0,000 s` | — |

### 6.3 Origine binaire : zone MLAS sans FDE (`[0x19027fc, 0x193d4f0)`) dans `onnxruntime 1.32.0`

* **Trou `.eh_frame` confirmé par GNU `readelf`** : **`0` FDE** entre `0x1902480..0x19027fc` et `0x193d4f0..0x193d4f5`, soit **`240 884` octets** consécutifs sans couverture CFI.
* **Ventilation des `318` samples (`46,300 s`) dans ce trou** :
  * **`MlasConvNchwcFloatKernelFma3`** (`0x191eff0..0x1920480`, identifié par correspondance prologue/offsets/boucle avec `SconvKernelFma3.S:72–96, 243` et `SconvKernelCommon.h:32–425` sur `microsoft/onnxruntime@v1.32.0`, incluant `sub rsi, -128` pour `BiasFilter`) : **`222` samples, `37,000 s` (`79,9 %`)**.
  * **Helpers `MlasConvNchwcFloatSingleFma3*`** (`0x1920481..0x1920900`) : **`36` samples, `4,300 s` (`9,3 %`)** — soit **`41,300 s` (`89,2 %`)** pour le noyau NCHWC et ses helpers.
  * **Autres plages MLAS du trou** (`0x1909xxx–0x190axxx`, `0x1920900..0x1920fff`, `MlasGemmFloatKernelFma3`, `MlasConvNchwFloatKernelFma3`) : **`60` samples, `5,000 s` (`10,8 %`)**.
* **Audit des sources MLAS (`microsoft/onnxruntime@v1.32.0`)** : sur les **`57`** fichiers `.S`/`.s`/`.h` de `onnxruntime/core/mlas/lib/x86_64/` (`27` déclarant `FUNCTION_ENTRY`), **`0 / 57`** contiennent des directives `.cfi_*`. Les prologues empilent `5` à `7` registres callee-saved et réutilisent `rbp` comme registre de travail.

### 6.4 Comportement de `go.opentelemetry.io/ebpf-profiler@v0.0.202649` (politique `STACK_DELTA_INVALID`)

* **Exécution réelle d'`elfunwindinfo.Extract()` (`v0.0.202649`) sur notre `.so`** : extrait `40 190` `BasicBlock`s (`321 578` deltas, `MinimumGap = 15`).
  * `0x0917aa4` (témoin positif) $\rightarrow$ `BasicBlock [0x917a20..0x917b74)` trouvé (`CFA = rsp + 8`).
  * `0x191f185`, `0x1920481`, `0x191e710`, `0x191cbc0` $\rightarrow$ `nil`, encadrés par `prev = [0x1902480..0x19027fc)` et `next = [0x193d4f0..0x193d86c)` (`gap = 240 884 > MinimumGap`).
* **Mécanisme dans le code source `v0.0.202649`** :
  * `processmanager/execinfomanager/manager.go:495–499` insère volontairement `sdtypes.UnwindInfoInvalid` (`STACK_DELTA_INVALID`) dès qu'un écart dépasse `MinimumGap` (`15` octets), puis propage ce marqueur en `FallbackInfo` aux pages intermédiaires sans delta propre (`manager.go:439–453`).
  * `support/ebpf/native_stack_trace.h:120–158` (`get_stack_delta`) lit `desc->fallbackInfo`, détecte `STACK_DELTA_INVALID`, positionne `metricID_UnwindNativeErrStackDeltaInvalid` et retourne `ERR_NATIVE_STACK_DELTA_INVALID`, interrompant l'unwinding après la frame courante (`native_stack_trace.ebpf.c:183–186`).
  * Ce comportement est **intentionnel et prudent** : le profiler refuse de dérouler avec des règles de pile potentiellement fausses dans une zone non couverte.

### 6.5 Distinction des niveaux de preuve

* **Démontré dans ce profil (`S2_run1`)** : (1) `SelectMergeProfile` contient `57,25 s` (`92,6 %` cgroup) contre `9,90 s` dans `SelectMergeStacktraces` ; (2) `318 / 318` samples ONNX `UNNAMED` (`46,300 s`) sont hors couverture FDE et ont `depth = 1`, tandis que `33 / 33` samples `NAMED` (`2,700 s`) sont couverts par une FDE et ont `depth = 35..43` ; (3) `89,2 %` du poids non déroulé est concentré dans `MlasConvNchwcFloatKernelFma3` et ses helpers.
* **Fortement étayé par le code source exact (`v0.0.202649` & `v1.32.0`)** : `elfunwindinfo.Extract()` ne trouve aucun `BasicBlock` sur cette zone, `loadDeltas()` y injecte `STACK_DELTA_INVALID` et le propage par `FallbackInfo`, et `get_stack_delta()` interrompt l'unwinding sur `STACK_DELTA_INVALID`.
* **Non encore démontré directement au runtime** : (1) lecture directe des BPF maps du processus en cours d'exécution ; (2) attribution individuelle des `318` samples aux `+1 390` occurrences de `bpf_native_errors_stack_delta_invalid` (compteur global hôte) ; (3) généralisation à d'autres versions d'ONNX Runtime ou d'autres architectures.

---

## 7. Limites & Suite

1. **Périmètre de couverture** : la capacité du profiler eBPF à couvrir tous les conteneurs et le noyau est une **capacité architecturale** du mode host-level ; ce benchmark n'a audité quantitativement que `ai-inference-bench`.
2. **Coût de cold-start ELF** : le parsing initial des tables `.eh_frame` sur l'hôte (~802 binaires, ~54,8 Mo de stack deltas) consomme ~30 s CPU au démarrage avant stabilisation (isolé via `OTEL_SETTLE_SECONDS=35`).
3. **Suite amont** : il ne s'agit pas d'un bug confirmé d'OpenTelemetry eBPF Profiler, mais d'une **limite de couverture d'unwinding liée à l'absence de métadonnées CFI dans les noyaux assembleur MLAS x86_64 d'ONNX Runtime `1.32.0`**, combinée au filtrage des frames sans `Function.Name` dans `SelectMergeStacktraces`. Le dossier reproductible ([2026-12-18-upstream-onnxruntime-mlas-cfi.en.md](./2026-12-18-upstream-onnxruntime-mlas-cfi.en.md)) fournit toutes les pièces pour ouvrir une discussion technique documentée côté OpenTelemetry et/ou ONNX Runtime.
