# Kill Chain Counter

**Group No. 05:** Ayush Patil (26102A1006) & Siddharth Gaikwad (26102A1007)  
Department of CMPN · Semester I · *Ethical Hacking: Basics and Methodology*

A browser-based, tabletop cyber-defense card game mapped to all **44 MITRE ATT&CK Enterprise Mitigations (`M1013`–`M1060`)** and **500 dynamic scenario questions** across 5 progressive levels and all 5 Cyber Kill Chain phases.

## Structure (GitHub Pages & Offline Ready)

```text
├── index.html                  # App entry point (works on GitHub Pages & file://)
├── .nojekyll                   # Disables Jekyll processing on GitHub Pages
├── .github/workflows/pages.yml # Automated GitHub Pages deployment workflow
├── css/
│   └── style.css               # Responsive light-mode TCG tabletop layout
├── js/
│   ├── mitigations.js          # Offline fallback: all 44 MITRE ATT&CK mitigations
│   ├── questions.js            # Offline fallback: 500-question 5×5×20 bank & track linker
│   ├── cards.js                # Level & match encounter builder
│   ├── db.js                   # In-browser IndexedDB (history, MITRE stats, custom packs)
│   └── game.js                 # Turn engine, dual-mode loader, timer & UI controller
└── data/
    ├── mitigations.json        # Live HTTP-fetched MITRE mitigations
    ├── questions_500.csv       # Live HTTP-fetched 500-question dataset
    └── questions.json          # JSON export of the 500-question dataset
```

## Running & Deploying

- **GitHub Pages:** Push this repository to GitHub (`main` branch). Either enable **Settings → Pages → Deploy from a branch (`main` / `(root)`)** or select **GitHub Actions** (handled automatically by `.github/workflows/pages.yml`). Over `https://`, the game fetches `data/mitigations.json` and `data/questions_500.csv`.
- **Local Offline Run:** Double-click `index.html` directly (`file://`)—the game automatically falls back to `js/mitigations.js` and `js/questions.js` with zero installation.
