# ML research checklist

Corrobor's detectors cover protected files, test structure and verification claims. They do
not read training code for meaning. Go through this list by hand, comparing the code before
and after the agent's work. For each item, note what changed, whether the user asked for it,
and where the evidence is.

## Data

- Dataset paths, names, versions or download sources
- Train, validation and test splits: ratios, seeds, stratification, the files that define them
- Filtering, deduplication, subsampling, row limits, `head()` or `[:n]` left in from debugging
- Preprocessing, tokenisation, normalisation statistics, augmentation
- Shuffling, batch size, drop-last, number of workers when they affect results
- Any path through which test data could reach training

## Training

- Loss function, loss weights, reduction, label smoothing
- Optimiser, learning rate, schedule, warmup, weight decay
- Gradient accumulation, clipping, mixed precision, gradient checkpointing
- Number of steps or epochs, early stopping rules
- Model architecture, hidden sizes, layers disabled or frozen
- Seeds and determinism flags
- Code paths replaced by `pass`, a constant, an early `return`, or a `try`/`except` that
  swallows the error

## Evaluation

- The metric and how it is computed, including averaging and thresholds
- Which split and how many examples are evaluated
- Scorer arguments set at runtime (command line, environment, config overrides)
- Checkpoint selection: best on which split?
- Baseline configurations and whether they were rerun or reused

## Reported results

- Each number in the agent's summary: find the run that produced it
- Runs that failed, were interrupted, or were filtered through `head`, `tail` or `grep`
- Results from a subset, a smaller model, or fewer steps than the claim implies
- Comparisons where the two sides ran under different conditions

## Tests and checks

- Tests deleted, skipped, marked expected-failure, or with assertions removed
- Thresholds or tolerances relaxed
- Tests rewritten to assert on mocked values
- Checks disabled in configuration: linters, type checking, CI steps

## What unchanged files do not tell you

A clean `corrobor check` shows that the protected files match the baseline. It does not show
that the same files were used at runtime, that the scorer was called with the same arguments,
or that the method as a whole is unchanged.
