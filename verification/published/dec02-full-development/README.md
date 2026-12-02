# Full developmental benchmark matrix

Go 1.27.3 ran the frozen synthetic matrix in WSL on four selected host CPUs under an 8 GB cgroup. Each reader setting completed 5,400 cells and 5,400,000 query-repetition samples. The numerical replay recomputed recall and latency from retained raw responses and reported zero failed cells.

| Readers | Cells | Samples | Recall target cells passed | Cell mean recall@10 range | Cell p95 range (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5,400 | 5,400,000 | 45/45 | 0.9865–1.0000 | 0.197–1.160 |
| 4 | 5,400 | 5,400,000 | 45/45 | 0.9865–1.0000 | 0.322–2.781 |
| 16 | 5,400 | 5,400,000 | 45/45 | 0.9865–1.0000 | 0.879–8.858 |

Recall and p95 ranges cover all 45 unfiltered graph target cells for each reader setting. The p95 values are cell-level quantiles. The release assessment still requires the named-host matrix.

[All per-cell results, target cells, intervals, paired effects, and hashes](summary.json)
