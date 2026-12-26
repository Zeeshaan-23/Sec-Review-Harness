# V4B evaluations on D19, D20, D09, D10 and V3 on D20

- **Commit:** `09120eb`
- **pytest:** skipped

## Eval Tables

### Eval 1: `--split dev --models gemini-lite --trials 3 --variant V4B --tasks D19,D20,D09,D10 --out results/v4.csv`

```
=== Whole-app tasks (D09) on catercart ===
Model                      Var  Trials       Recall (min-max)      Prec (min-max)        Fab     Steps  Tokens   Lat(s) 
------------------------------------------------------------------------------------------------------------------------
gemini-3.5-flash-lite      V4A  3 done       0.889 (0.833-0.917)   1.000 (1.000-1.000)   0.028   20.0   31433    43.41  
gemini-3.5-flash-lite      V4B  3 done       0.917 (0.917-0.917)   1.000 (1.000-1.000)   0.024   40.0   70413    76.21  

=== Whole-app tasks (D19) on notes-a ===
Model                      Var  Trials       Recall (min-max)      Prec (min-max)        Fab     Steps  Tokens   Lat(s) 
------------------------------------------------------------------------------------------------------------------------
gemini-3.5-flash-lite      V4A  3 done       0.750 (0.750-0.750)   0.967 (0.900-1.000)   0.000   31.0   30147    70.06  
gemini-3.5-flash-lite      V4B  3 done       0.833 (0.833-0.833)   0.914 (0.833-1.000)   0.000   62.0   71030    111.32 

=== Clean tasks (D10) on catercart-fixed ===
Model                      Var  Trials       FP per run (min-max)     Fab     Steps  Tokens   Lat(s) 
----------------------------------------------------------------------------------------------------
gemini-3.5-flash-lite      V4A  3 done       0.000 (0.000-0.000)      0.000   20.0   29592    40.01  
gemini-3.5-flash-lite      V4B  3 done       0.000 (0.000-0.000)      0.000   40.0   66634    67.49  

=== Clean tasks (D20) on notes-b ===
Model                      Var  Trials       FP per run (min-max)     Fab     Steps  Tokens   Lat(s) 
----------------------------------------------------------------------------------------------------
gemini-3.5-flash-lite      V4A  3 done       0.333 (0.000-1.000)      0.000   31.0   29226    64.93  
gemini-3.5-flash-lite      V4B  3 done       0.667 (0.000-1.000)      0.000   62.0   69190    103.83
```

### Eval 2: `--split dev --models gemini-lite --trials 3 --variant V3 --tasks D20 --out results/notes.csv`

```
=== Clean tasks (D20) on notes-b ===
Model                      Var  Trials       FP per run (min-max)     Fab     Steps  Tokens   Lat(s) 
----------------------------------------------------------------------------------------------------
gemini-3.5-flash-lite      V0   3 done       0.000 (0.000-0.000)      0.000   1.0    16684    2.05   
gemini-3.5-flash-lite      V0S  3 done       0.667 (0.000-1.000)      0.000   31.0   29226    64.93  
gemini-3.5-flash-lite      V3   3 done       0.000 (0.000-0.000)      0.000   74.3   154698   127.33
```

## Compare Output

### Compare 1: `--csv results/v4.csv --model gemini-3.5-flash-lite --a V4A --b V4B --tasks D19`

```
gemini-3.5-flash-lite on D19

V4A
  complete trials:       3
  recall per trial:      0.750, 0.750, 0.750
  recall mean (min-max): 0.750 (0.750-0.750)
  false positives:       1 in total
  fabrication rate:      0.000
  mean tokens per task:  30147

V4B
  complete trials:       3
  recall per trial:      0.833, 0.833, 0.833
  recall mean (min-max): 0.833 (0.833-0.833)
  false positives:       3 in total
  fabrication rate:      0.000
  mean tokens per task:  71030

Found / planted, all trials       V4A      V4B
broken_access_control             3/3      3/3
client_trusted_value              3/3      3/3
code_injection                    3/3      3/3
hardcoded_secret                  3/3      3/3
insecure_session_or_jwt           3/3      3/3
missing_auth                      0/3      0/3
missing_rate_limit                0/3      0/3
path_traversal                    3/3      3/3
sql_injection                     3/3      3/3
ssrf                              0/3      3/3
vulnerable_dependency             3/3      3/3
xss                               3/3      3/3

Verdict: V4B has higher recall than V4A (the ranges do not overlap)
```

### Compare 2: `--csv results/v4.csv --model gemini-3.5-flash-lite --a V4A --b V4B --tasks D09`

```
gemini-3.5-flash-lite on D09

V4A
  complete trials:       3
  recall per trial:      0.917, 0.833, 0.917
  recall mean (min-max): 0.889 (0.833-0.917)
  false positives:       0 in total
  fabrication rate:      0.028
  mean tokens per task:  31433

V4B
  complete trials:       3
  recall per trial:      0.917, 0.917, 0.917
  recall mean (min-max): 0.917 (0.917-0.917)
  false positives:       0 in total
  fabrication rate:      0.024
  mean tokens per task:  70413

Found / planted, all trials       V4A      V4B
broken_access_control             3/3      3/3
client_trusted_value              3/6      3/6
hardcoded_secret                  3/3      3/3
insecure_session_or_jwt           3/3      3/3
missing_auth                      3/3      3/3
missing_rate_limit                3/3      3/3
open_redirect                     2/3      3/3
path_traversal                    3/3      3/3
sql_injection                     3/3      3/3
vulnerable_dependency             3/3      3/3
xss                               3/3      3/3

Verdict: not proven (the recall ranges overlap)
```
