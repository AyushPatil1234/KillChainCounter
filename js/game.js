/**
 * Kill Chain Counter - Core Game Engine & UI Controller (game.js)
 * Group No. 05: Ayush Patil (26102A1006) & Siddharth Gaikwad (26102A1007)
 */

(() => {
  const {
    KILL_CHAIN_STAGES,
    DEFENSE_CARDS,
    LEVELS,
    createMatchContext,
    pickDynamicQuestion,
    setCustomQuestions,
    clearCustomQuestions,
    getCustomPackMeta,
    hydrateExternalBank,
    exportFlatQuestions
  } = window.GAME_DATA;
  const DB = window.KCC_DB;

  const MAX_INTEGRITY = 100;
  const BASE_POINTS = 100;
  const FALSE_POSITIVE_BONUS = 100;
  const PARTIAL_PENALTY_BY_STAGE = { 1: 8, 2: 8, 3: 12, 4: 12, 5: 15 };
  const STORAGE_KEY = 'kill_chain_counter_progress_v2';

  const ICONS = {
    lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    fileLock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><path d="M9 15l2 2 4-4"/></svg>',
    key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M21 2l-9.6 9.6M15.5 7.5l3 3"/></svg>',
    badge: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
    power: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>',
    firewall: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="3" y1="10" x2="21" y2="10"/><line x1="3" y1="15" x2="21" y2="15"/><line x1="12" y1="4" x2="12" y2="10"/><line x1="8" y1="10" x2="8" y2="15"/><line x1="16" y1="15" x2="16" y2="20"/></svg>',
    patch: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 2v6m0 8v6M4.93 4.93l4.24 4.24m5.66 5.66l4.24 4.24M2 12h6m8 0h6"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
    vlan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="2" y="3" width="6" height="6" rx="1"/><rect x="16" y="3" width="6" height="6" rx="1"/><rect x="9" y="15" width="6" height="6" rx="1"/><path d="M8 6h8M5 9v3h14V9M12 12v3"/></svg>',
    code: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>',
    users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
    report: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>',
    threat: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M12 8v4m0 4h.01"/></svg>',
    neutralized: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>'
  };

  const state = {
    currentLevelId: 1,
    currentPhase: 1,
    killChainStage: 1,
    integrity: MAX_INTEGRITY,
    score: 0,
    encounterIndex: 0,
    phaseAttempts: 1,
    pivotsRemaining: 3,
    pivotNumber: 0,
    usedBaseIds: new Set(),
    matchContext: null,
    currentThreat: null,
    hand: [],
    playedCard: null,
    threatNeutralized: false,
    resolutionQuality: null,
    waveLog: [],
    timeLeft: 420,
    timerId: null,
    isPaused: false,
    demoUnlockAll: false,
    dataSource: 'Local JS (file:// fallback)',
    lastScorecardData: null,
    feedback: {
      type: 'info',
      badge: 'JUDGE',
      text: ''
    },
    progress: loadProgress()
  };

  function loadProgress() {
    const fallback = { unlockedLevel: 1, bestByLevel: {} };
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return fallback;
      const parsed = JSON.parse(raw);
      return {
        unlockedLevel: Math.max(1, Math.min(LEVELS.length, Number(parsed.unlockedLevel) || 1)),
        bestByLevel: parsed.bestByLevel && typeof parsed.bestByLevel === 'object' ? parsed.bestByLevel : {}
      };
    } catch (_err) {
      return fallback;
    }
  }

  function saveProgress() {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state.progress));
    } catch (_err) {
      // Offline/private fallback
    }
  }

  const $ = (id) => document.getElementById(id);

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatScenarioHtml(text) {
    const safe = escapeHtml(text);
    const tokenPattern =
      /(\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|#[A-Z]+-\d+|\B\/(?:opt|var|etc|tmp|dev|srv|debug|internal|status|uploads|plugins|api|root|home|lib|usr|boot)[^\s,.;:)]*|\b(?:NOPASSWD|TLS 1\.3|SHA-256|CAP_SYS_ADMIN|SeImpersonatePrivilege|uname -r|apt-cache|rpm -q|chmod \d{3,4}|0[67]\d{2})\b)/g;
    return safe.replace(tokenPattern, '<span class="kw-token">$1</span>');
  }

  function showScreen(screenId) {
    if (screenId !== 'screen-game') {
      stopLevelTimer();
      state.isPaused = false;
      updatePauseUi();
    }
    document.querySelectorAll('.screen').forEach((el) => {
      el.classList.toggle('active', el.id === screenId);
    });
  }

  function openRulesModal() {
    $('modal-rules').classList.remove('hidden');
  }

  function closeRulesModal() {
    $('modal-rules').classList.add('hidden');
  }

  function openGameOverModal(customReason) {
    stopLevelTimer();
    state.isPaused = false;
    updatePauseUi();
    const level = getCurrentLevel();
    const expectedTotal = 5 + level.attackerPivots;
    $('gameover-score').textContent = String(state.score);
    $('gameover-waves').textContent = `${state.waveLog.length} / ${expectedTotal}`;
    $('gameover-reason').textContent =
      customReason ||
      `System Integrity hit 0% during "${getCurrentThreat().title}" at Stage ${state.killChainStage} (${getStageInfo(state.killChainStage).name}).`;
    $('modal-gameover').classList.remove('hidden');

    if (DB) {
      DB.saveMatchRecord({
        timestamp: new Date().toISOString(),
        levelId: level.id,
        levelName: level.name,
        outcome: 'Breach',
        rank: '-',
        score: state.score,
        integrity: state.integrity,
        optimalCount: state.waveLog.filter((w) => w.quality === 'optimal').length,
        partialCount: state.waveLog.filter((w) => w.quality === 'partial').length
      });
    }
  }

  function closeGameOverModal() {
    $('modal-gameover').classList.add('hidden');
  }

  function updatePauseUi() {
    const overlay = $('pause-overlay');
    const btn = $('btn-pause');
    if (overlay) overlay.classList.toggle('hidden', !state.isPaused);
    if (btn) {
      btn.textContent = state.isPaused ? 'Resume' : 'Pause';
      btn.classList.toggle('btn-paused', state.isPaused);
    }
  }

  function togglePause() {
    if (!$('screen-game').classList.contains('active')) return;
    if (!$('modal-gameover').classList.contains('hidden')) return;
    state.isPaused = !state.isPaused;
    updatePauseUi();
  }

  function toggleDemoUnlock() {
    state.demoUnlockAll = !state.demoUnlockAll;
    const btn = $('btn-demo-unlock');
    if (btn) {
      btn.textContent = state.demoUnlockAll ? 'Demo Mode: ON' : 'Demo: Unlock All';
      btn.classList.toggle('btn-demo-on', state.demoUnlockAll);
    }
    renderLevelSelector();
  }

  function getCurrentLevel() {
    return LEVELS.find((lvl) => lvl.id === state.currentLevelId) || LEVELS[0];
  }

  function getCurrentThreat() {
    return state.currentThreat;
  }

  function getStageInfo(stageNumber) {
    return KILL_CHAIN_STAGES.find((s) => s.stage === stageNumber) || KILL_CHAIN_STAGES[0];
  }

  function getDefenseCard(cardId) {
    return DEFENSE_CARDS.find((c) => c.id === cardId);
  }

  function shuffleArray(items) {
    const copy = items.slice();
    for (let i = copy.length - 1; i > 0; i -= 1) {
      const j = Math.floor(Math.random() * (i + 1));
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy;
  }

  function dealHandForThreat(threat) {
    const bestCard = getDefenseCard(threat.bestMitigation);
    const workableCard = getDefenseCard(threat.workableMitigation);
    const excludedIds = new Set([threat.bestMitigation, threat.workableMitigation]);
    const otherCards = shuffleArray(DEFENSE_CARDS.filter((c) => !excludedIds.has(c.id))).slice(0, 2);
    return shuffleArray([bestCard, workableCard, ...otherCards].filter(Boolean));
  }

  function formatDuration(totalSeconds) {
    const sec = Math.max(0, Math.floor(totalSeconds));
    const m = String(Math.floor(sec / 60)).padStart(2, '0');
    const s = String(sec % 60).padStart(2, '0');
    return `${m}:${s}`;
  }

  function stopLevelTimer() {
    if (state.timerId !== null) {
      window.clearInterval(state.timerId);
      state.timerId = null;
    }
  }

  function startLevelTimer(resetToLevelLimit = true) {
    stopLevelTimer();
    if (resetToLevelLimit) {
      state.timeLeft = getCurrentLevel().timeLimitSec || 420;
    }
    state.timerId = window.setInterval(() => {
      const gameActive = $('screen-game').classList.contains('active');
      const rulesOpen = !$('modal-rules').classList.contains('hidden');
      const gameOverOpen = !$('modal-gameover').classList.contains('hidden');
      if (!gameActive || rulesOpen || gameOverOpen || state.isPaused || state.integrity <= 0) {
        return;
      }

      state.timeLeft = Math.max(0, state.timeLeft - 1);
      renderTimer();
      if (state.timeLeft === 0) {
        openGameOverModal('Level timer expired (00:00) before all CampusNet phases were secured.');
      }
    }, 1000);
  }

  function renderTimer() {
    const pill = $('hud-timer-pill');
    const val = $('hud-timer-value');
    if (!pill || !val) return;

    pill.className = 'hud-pill timer-pill';
    val.textContent = formatDuration(state.timeLeft);
    if (state.timeLeft <= 30) {
      pill.classList.add('danger');
    } else if (state.timeLeft <= 90) {
      pill.classList.add('warn');
    }
  }

  function startLevel(levelId) {
    const level = LEVELS.find((l) => l.id === levelId);
    const maxUnlocked = state.demoUnlockAll ? LEVELS.length : state.progress.unlockedLevel;
    if (!level || levelId > maxUnlocked) return;

    state.currentLevelId = levelId;
    resetLevelState();
    showScreen('screen-game');
    renderGameBoard();
  }

  function drawPhaseThreat(phase, isPivot) {
    const q = pickDynamicQuestion(state.currentLevelId, phase, state.usedBaseIds, state.matchContext);
    state.usedBaseIds.add(q.baseId);
    q.isPivot = isPivot;
    q.pivotNumber = isPivot ? state.pivotNumber : 0;
    return q;
  }

  function resetLevelState() {
    closeGameOverModal();
    const level = getCurrentLevel();
    state.currentPhase = 1;
    state.killChainStage = 1;
    state.integrity = MAX_INTEGRITY;
    state.score = 0;
    state.encounterIndex = 0;
    state.phaseAttempts = 1;
    state.pivotsRemaining = level.attackerPivots;
    state.pivotNumber = 0;
    state.usedBaseIds = new Set();
    state.matchContext = createMatchContext();
    state.playedCard = null;
    state.threatNeutralized = false;
    state.resolutionQuality = null;
    state.waveLog = [];
    state.isPaused = false;
    updatePauseUi();

    state.currentThreat = drawPhaseThreat(1, false);
    state.hand = dealHandForThreat(state.currentThreat);
    state.feedback = {
      type: 'info',
      badge: 'PHASE 1 · RECON',
      text: `Red Team opened a ${state.currentThreat.trackLabel} probe (${state.matchContext.vars.host}). Play 1 Defense Card for 0% HP loss.`
    };
    startLevelTimer(true);
  }

  function restartCurrentLevel() {
    resetLevelState();
    renderGameBoard();
  }

  function playDefenseCard(cardId) {
    if (state.integrity <= 0 || state.timeLeft <= 0 || state.isPaused) return;

    const card = getDefenseCard(cardId);
    const threat = getCurrentThreat();
    const stageInfo = getStageInfo(state.killChainStage);
    if (!card || !threat) return;

    if (state.threatNeutralized) {
      state.feedback = {
        type: 'info',
        badge: 'CONTAINED',
        text: 'Already handled! Click "Next Turn" to advance.'
      };
      renderFeedback();
      return;
    }

    const isBest = card.id === threat.bestMitigation;
    const isWorkable = card.id === threat.workableMitigation;

    if (isBest) {
      state.threatNeutralized = true;
      state.resolutionQuality = 'optimal';
      if (DB) DB.recordMitigationOutcome(card.id, 'optimal');
      state.playedCard = {
        card,
        outcome: 'optimal',
        label: 'OPTIMAL · 0% HP'
      };
      const baseEarned = BASE_POINTS * stageInfo.multiplier;
      const fpBonus = threat.isFalsePositive ? FALSE_POSITIVE_BONUS : 0;
      const totalEarned = baseEarned + fpBonus;
      state.score += totalEarned;

      state.waveLog.push({
        wave: state.encounterIndex + 1,
        threatTitle: threat.title,
        isFalsePositive: threat.isFalsePositive,
        isPivot: threat.isPivot,
        stageStopped: state.killChainStage,
        stageName: stageInfo.name,
        cardName: card.name,
        mitreId: card.id,
        quality: 'optimal',
        penalty: 0,
        compromisedPart: '',
        points: totalEarned
      });

      state.feedback = threat.isFalsePositive
        ? {
            type: 'success',
            badge: 'OPTIMAL · VERIFIED',
            text: `Best choice (${card.id})! False positive cleared (+${totalEarned} pts, 0% HP loss). ${card.explanation}`
          }
        : {
            type: 'success',
            badge: `OPTIMAL ${stageInfo.multiplier}×`,
            text: `Best control (${card.id}: ${card.name})! +${totalEarned} pts & 0% compromise. ${card.explanation}`
          };
    } else if (isWorkable) {
      state.threatNeutralized = true;
      state.resolutionQuality = 'partial';
      if (DB) DB.recordMitigationOutcome(card.id, 'partial');
      const penalty = PARTIAL_PENALTY_BY_STAGE[state.killChainStage] || 10;
      state.integrity = Math.max(0, state.integrity - penalty);
      const earned = Math.round(BASE_POINTS * stageInfo.multiplier * 0.5);
      state.score += earned;

      state.playedCard = {
        card,
        outcome: 'partial',
        label: `PARTIAL -${penalty}% HP`
      };

      const bestCard = getDefenseCard(threat.bestMitigation);

      state.waveLog.push({
        wave: state.encounterIndex + 1,
        threatTitle: threat.title,
        isFalsePositive: threat.isFalsePositive,
        isPivot: threat.isPivot,
        stageStopped: state.killChainStage,
        stageName: stageInfo.name,
        cardName: card.name,
        mitreId: card.id,
        quality: 'partial',
        penalty,
        compromisedPart: threat.compromisedPart,
        points: earned
      });

      if (state.integrity <= 0) {
        renderGameBoard();
        openGameOverModal(
          `Partial mitigation (${card.id}) left "${threat.compromisedPart}" exposed (${threat.compromiseReason}), dropping System Integrity to 0%.`
        );
        return;
      }

      state.feedback = {
        type: 'warning',
        badge: `PARTIAL (-${penalty}% HP)`,
        text: `Workable (${card.id}), +${earned} pts — Compromised: ${threat.compromisedPart}. Reason: ${threat.compromiseReason} (Best: ${bestCard ? `${bestCard.id} ${bestCard.name}` : threat.bestMitigation}).`
      };
    } else {
      // Failed mitigation: 1 card allowed per step -> deduct HP & scenario proceeds to next Kill Chain step!
      if (DB) DB.recordMitigationOutcome(card.id, 'mismatch');
      const damage = stageInfo.damage;
      state.integrity = Math.max(0, state.integrity - damage);
      const nextStage = Math.min(KILL_CHAIN_STAGES.length, state.killChainStage + 1);

      state.playedCard = {
        card,
        outcome: 'failed',
        label: `FAILED → STAGE ${nextStage}`
      };

      if (state.integrity <= 0) {
        renderGameBoard();
        openGameOverModal(
          `${card.id} (${card.name}) failed to stop "${threat.attackType}", dropping CampusNet Integrity to 0%.`
        );
        return;
      }

      state.killChainStage = nextStage;
      state.hand = dealHandForThreat(threat);
      state.feedback = {
        type: 'error',
        badge: `FAILED · STAGE ${nextStage}`,
        text: `${card.id} (${card.name}) failed against "${threat.attackType}" (-${damage}% HP). Scenario escalated to Stage ${nextStage} (${getStageInfo(nextStage).name}) with a fresh hand.`
      };
    }

    renderGameBoard();
  }

  function skipAndEscalateStep() {
    const currentStageInfo = getStageInfo(state.killChainStage);
    const damage = currentStageInfo.damage;
    state.integrity = Math.max(0, state.integrity - damage);

    if (state.integrity <= 0) {
      renderGameBoard();
      openGameOverModal();
      return;
    }

    const nextStage = Math.min(KILL_CHAIN_STAGES.length, state.killChainStage + 1);
    state.killChainStage = nextStage;
    state.playedCard = null;
    state.hand = dealHandForThreat(getCurrentThreat());

    state.feedback = {
      type: 'error',
      badge: `ESCALATED · STAGE ${nextStage}`,
      text: `No defense played! Scenario advanced (-${damage}% HP) to Stage ${nextStage} (${getStageInfo(nextStage).name}).`
    };

    renderGameBoard();
  }

  function shouldTriggerReactivePivot() {
    if (state.pivotsRemaining <= 0 || state.phaseAttempts >= 3) return false;
    const phasesAfterThis = 5 - state.currentPhase;
    const maxFuturePivots = phasesAfterThis * 2;

    if (state.resolutionQuality === 'partial') return true;
    if (state.pivotsRemaining > maxFuturePivots) return true;
    if (state.phaseAttempts === 1 && state.pivotsRemaining >= phasesAfterThis) return true;
    return false;
  }

  function handleEndTurn() {
    if (state.integrity <= 0 || state.timeLeft <= 0 || state.isPaused) return;

    if (state.threatNeutralized) {
      if (shouldTriggerReactivePivot()) {
        const wasPartial = state.resolutionQuality === 'partial';
        state.pivotsRemaining -= 1;
        state.phaseAttempts += 1;
        state.pivotNumber += 1;
        state.encounterIndex += 1;
        state.killChainStage = state.currentPhase;
        state.threatNeutralized = false;
        state.resolutionQuality = null;
        state.playedCard = null;
        state.currentThreat = drawPhaseThreat(state.currentPhase, true);
        state.hand = dealHandForThreat(state.currentThreat);

        const stageInfo = getStageInfo(state.currentPhase);
        state.feedback = {
          type: 'warning',
          badge: `REACTIVE PIVOT #${state.pivotNumber}`,
          text: wasPartial
            ? `Partial defense left an opening! Red Team pivoted immediately inside ${stageInfo.name} (${stageInfo.multiplier}×).`
            : `Previous vector blocked! Red Team adapted with an alternate strategy in ${stageInfo.name} (${stageInfo.multiplier}×).`
        };
        renderGameBoard();
        return;
      }

      if (state.currentPhase < 5) {
        state.currentPhase += 1;
        state.phaseAttempts = 1;
        state.encounterIndex += 1;
        state.killChainStage = state.currentPhase;
        state.threatNeutralized = false;
        state.resolutionQuality = null;
        state.playedCard = null;
        state.currentThreat = drawPhaseThreat(state.currentPhase, false);
        state.hand = dealHandForThreat(state.currentThreat);

        const nextStageInfo = getStageInfo(state.currentPhase);
        state.feedback = {
          type: 'info',
          badge: `PHASE ${state.currentPhase} · ${nextStageInfo.shortName.toUpperCase()}`,
          text: `Campaign continues along the ${state.currentThreat.trackLabel} (${nextStageInfo.name}, ${nextStageInfo.multiplier}×). Play 1 Defense Card.`
        };
        renderGameBoard();
      } else {
        stopLevelTimer();
        completeLevel();
      }
      return;
    }

    skipAndEscalateStep();
  }

  function computeRank(score, integrity, log) {
    const maxScore = log.reduce((sum, entry) => {
      const mult = getStageInfo(entry.stageStopped).multiplier;
      return sum + BASE_POINTS * mult + (entry.isFalsePositive ? FALSE_POSITIVE_BONUS : 0);
    }, 0);
    const ratio = maxScore > 0 ? score / maxScore : 0;
    if (integrity >= 85 && ratio >= 0.85) return 'S';
    if (integrity >= 65 && ratio >= 0.65) return 'A';
    if (integrity >= 40 && ratio >= 0.45) return 'B';
    return 'C';
  }

  function completeLevel() {
    const level = getCurrentLevel();
    const rank = computeRank(state.score, state.integrity, state.waveLog);
    const rankOrder = { S: 4, A: 3, B: 2, C: 1 };

    let unlockedText = 'All 5 Levels Mastered!';
    if (level.id < LEVELS.length && state.progress.unlockedLevel <= level.id) {
      state.progress.unlockedLevel = level.id + 1;
      unlockedText = `Level ${level.id + 1} Unlocked!`;
    } else if (level.id < LEVELS.length) {
      unlockedText = `Level ${level.id + 1} Ready`;
    }

    const prevBest = state.progress.bestByLevel[level.id];
    const shouldUpdateRank = !prevBest || rankOrder[rank] > rankOrder[prevBest.rank];
    const bestScore = prevBest ? Math.max(prevBest.score, state.score) : state.score;
    state.progress.bestByLevel[level.id] = {
      rank: shouldUpdateRank ? rank : prevBest.rank,
      score: bestScore
    };
    saveProgress();

    state.lastScorecardData = {
      level,
      rank,
      score: state.score,
      integrity: state.integrity,
      timeRemaining: formatDuration(state.timeLeft),
      waveLog: state.waveLog.map((e) => ({ ...e }))
    };

    if (DB) {
      DB.saveMatchRecord({
        timestamp: new Date().toISOString(),
        levelId: level.id,
        levelName: level.name,
        outcome: `Rank ${rank}`,
        rank,
        score: state.score,
        integrity: state.integrity,
        optimalCount: state.waveLog.filter((w) => w.quality === 'optimal').length,
        partialCount: state.waveLog.filter((w) => w.quality === 'partial').length
      });
    }

    renderScorecard(level, rank, unlockedText);
    showScreen('screen-scorecard');
  }

  function exportMarkdownReport() {
    const data = state.lastScorecardData;
    if (!data) return;

    const lines = [
      `# Kill Chain Counter — Post-Incident Assessment Report`,
      ``,
      `- **Level:** ${data.level.name} (${data.level.difficulty})`,
      `- **Final Rank:** ${data.rank}`,
      `- **Score:** ${data.score}`,
      `- **Remaining Integrity:** ${data.integrity}%`,
      `- **Time Remaining:** ${data.timeRemaining}`,
      ``,
      `## MITRE ATT&CK Play Log`,
      ``,
      `| # | Scenario | Stage | Control Played | Quality | Points |`,
      `|---|----------|-------|----------------|---------|--------|`,
      ...data.waveLog.map((e) => {
        const qual = e.quality === 'partial' ? `Partial (-${e.penalty}% HP: ${e.compromisedPart})` : 'Optimal';
        return `| ${e.wave} | ${e.threatTitle} | Stage ${e.stageStopped} (${e.stageName}) | ${e.mitreId} ${e.cardName} | ${qual} | +${e.points} |`;
      })
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `KillChainCounter_Level${data.level.id}_Report.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function renderLevelSelector() {
    const grid = $('level-grid');
    grid.innerHTML = '';
    const maxUnlocked = state.demoUnlockAll ? LEVELS.length : state.progress.unlockedLevel;

    LEVELS.forEach((level) => {
      const unlocked = level.id <= maxUnlocked;
      const best = state.progress.bestByLevel[level.id];

      const card = document.createElement('article');
      card.className = `level-card ${unlocked ? 'unlocked' : 'locked'}`;

      const topRow = document.createElement('div');
      topRow.className = 'level-card-top';

      const moocTag = document.createElement('span');
      moocTag.className = 'level-mooc';
      moocTag.textContent = level.subtitle;

      const statusPill = document.createElement('span');
      statusPill.className = `level-rank-pill ${unlocked ? '' : 'locked-pill'}`;
      statusPill.textContent = best
        ? `Rank ${best.rank} · ${best.score}`
        : unlocked
          ? state.demoUnlockAll && level.id > state.progress.unlockedLevel
            ? 'Demo Open'
            : 'Ready'
          : `Clear L${level.id - 1}`;

      topRow.append(moocTag, statusPill);

      const body = document.createElement('div');
      const diffBadge = document.createElement('span');
      diffBadge.className = `diff-tag diff-${(level.difficulty || 'Foundational').toLowerCase()}`;
      diffBadge.textContent = level.difficulty || 'Foundational';
      const title = document.createElement('h3');
      title.textContent = level.name;
      const desc = document.createElement('p');
      desc.textContent = level.description;
      body.append(diffBadge, title, desc);

      const meta = document.createElement('div');
      meta.className = 'level-meta-row';
      meta.textContent = `5 Phases + ${level.attackerPivots} Pivots · ${formatDuration(level.timeLimitSec)}`;

      const actionBtn = document.createElement('button');
      actionBtn.type = 'button';
      actionBtn.className = `btn ${unlocked ? 'btn-primary' : 'btn-soft'}`;
      actionBtn.disabled = !unlocked;
      actionBtn.textContent = unlocked ? 'Play Match' : 'Locked';
      actionBtn.addEventListener('click', () => startLevel(level.id));

      card.append(topRow, body, meta, actionBtn);
      grid.appendChild(card);
    });
  }

  function renderKillChainTrack() {
    const track = $('killchain-track');
    track.innerHTML = '';

    KILL_CHAIN_STAGES.forEach((stageObj) => {
      const li = document.createElement('li');
      li.className = 'kc-node';
      if (state.threatNeutralized && stageObj.stage === state.killChainStage) {
        li.classList.add('stopped');
      } else if (stageObj.stage === state.killChainStage) {
        li.classList.add('current');
      } else if (stageObj.stage < state.killChainStage) {
        li.classList.add('passed');
      }

      li.innerHTML = `<span class="kc-num">${stageObj.stage}.</span><span>${stageObj.shortName}</span>`;
      track.appendChild(li);
    });

    const activeStage = getStageInfo(state.killChainStage);
    const pill = $('hud-multiplier-pill');
    pill.textContent = `${activeStage.multiplier}× (+${activeStage.multiplier * BASE_POINTS})`;
    pill.className = 'multiplier-pill';
    if (activeStage.multiplier === 2) pill.classList.add('tier-mid');
    if (activeStage.multiplier === 1) pill.classList.add('tier-late');
  }

  function renderHud() {
    const level = getCurrentLevel();
    const expectedTotal = 5 + level.attackerPivots;

    $('hud-level-name').textContent = level.name;
    $('hud-wave').textContent = `${state.encounterIndex + 1} / ${expectedTotal}`;

    $('hud-integrity-value').textContent = `${state.integrity}%`;
    const bar = $('hud-integrity-bar');
    bar.style.width = `${state.integrity}%`;
    bar.className = 'progress-fill';
    if (state.integrity <= 35) bar.classList.add('danger');
    else if (state.integrity <= 65) bar.classList.add('warn');
    $('integrity-progressbar').setAttribute('aria-valuenow', String(state.integrity));

    $('hud-score-value').textContent = String(state.score);
    $('deck-remaining').textContent = `Phase ${state.currentPhase} of 5`;

    const pivotsEl = $('deck-pivots');
    if (pivotsEl) {
      pivotsEl.textContent = `Attacker Pivots Left: ${state.pivotsRemaining}`;
    }
  }

  function renderThreatCard() {
    const threat = getCurrentThreat();
    const cardEl = $('threat-card');
    cardEl.classList.remove('neutralized', 'partial');
    if (state.threatNeutralized) {
      cardEl.classList.add(state.resolutionQuality === 'partial' ? 'partial' : 'neutralized');
    }

    $('threat-week').textContent = threat.isPivot
      ? `${threat.moocWeek} · Pivot #${threat.pivotNumber}`
      : threat.moocWeek;
    $('threat-title').textContent = threat.title;
    $('threat-indicator').textContent = threat.indicator;
    $('threat-description').innerHTML = formatScenarioHtml(threat.description);
    $('threat-art-icon').innerHTML = state.threatNeutralized ? ICONS.neutralized : ICONS.threat;

    const badge = $('threat-status-badge');
    if (!state.threatNeutralized) {
      badge.className = 'threat-status active';
      badge.textContent = 'ACTIVE';
    } else if (state.resolutionQuality === 'partial') {
      badge.className = 'threat-status partial';
      badge.textContent = 'PARTIAL';
    } else {
      badge.className = 'threat-status neutralized';
      badge.textContent = 'OPTIMAL';
    }
  }

  function renderPlayedSlot() {
    const slotEl = $('played-card-slot');
    if (!slotEl) return;

    if (!state.playedCard) {
      slotEl.className = 'played-card-slot empty';
      slotEl.innerHTML = `
        <div class="slot-placeholder">
          <span class="slot-icon">🛡️</span>
          <strong>Pick 1 Card</strong>
          <small>Play 1 mitigation card from your hand (or press keys 1–4).</small>
        </div>
      `;
      return;
    }

    const { card, outcome, label } = state.playedCard;
    const showHint = state.currentLevelId <= 2 && card.plainLabel;
    slotEl.className = 'played-card-slot occupied';
    slotEl.innerHTML = `
      <div class="defense-card" data-type="${card.cardType || 'network'}">
        <div class="played-status-bar ${outcome}">
          <span>${label}</span>
          <span>${card.id}</span>
        </div>
        <div class="card-top">
          <h4 class="card-name">${card.name}</h4>
        </div>
        ${showHint ? `<div class="card-plain-hint">${card.plainLabel}</div>` : ''}
        <div class="card-art-window">
          ${ICONS[card.icon] || ICONS.badge}
          <span class="mitre-tag">${card.id}</span>
        </div>
        <div class="card-rule-box">
          <p class="card-summary">${card.summary}</p>
        </div>
      </div>
    `;
  }

  function renderFeedback() {
    const banner = $('feedback-banner');
    banner.className = `feedback-banner ${state.feedback.type}`;
    $('feedback-badge').textContent = state.feedback.badge;
    $('feedback-text').textContent = state.feedback.text;
  }

  function renderHandAndControls() {
    const handEl = $('defender-hand');
    handEl.innerHTML = '';
    const showPlainHint = state.currentLevelId <= 2;

    state.hand.forEach((card, idx) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'defense-card';
      btn.dataset.cardId = card.id;
      btn.dataset.type = card.cardType || 'network';

      if (state.threatNeutralized) {
        btn.classList.add('round-locked');
      }

      btn.innerHTML = `
        <div class="card-top">
          <h4 class="card-name">${card.name}</h4>
          <span class="card-key-num" title="Shortcut key ${idx + 1}">${idx + 1}</span>
        </div>
        ${showPlainHint && card.plainLabel ? `<div class="card-plain-hint">${card.plainLabel}</div>` : ''}
        <div class="card-art-window">
          ${ICONS[card.icon] || ICONS.badge}
          <span class="mitre-tag">${card.id}</span>
        </div>
        <div class="card-rule-box">
          <p class="card-summary">${card.summary}</p>
        </div>
      `;

      btn.addEventListener('click', () => playDefenseCard(card.id));
      handEl.appendChild(btn);
    });

    const stageInfo = getStageInfo(state.killChainStage);
    const endTurnBtn = $('btn-end-turn');

    if (state.threatNeutralized) {
      const willFinish = state.currentPhase === 5 && !shouldTriggerReactivePivot();
      endTurnBtn.textContent = willFinish ? 'View Scorecard →' : 'Next Turn →';
      endTurnBtn.className = 'btn btn-turn ready-next';
    } else {
      endTurnBtn.textContent = `Skip & Escalate (-${stageInfo.damage}% HP)`;
      endTurnBtn.className = 'btn btn-turn';
    }
  }

  function renderGameBoard() {
    renderKillChainTrack();
    renderHud();
    renderTimer();
    renderThreatCard();
    renderPlayedSlot();
    renderFeedback();
    renderHandAndControls();
  }

  function renderScorecard(level, rank, unlockedText) {
    $('scorecard-subtitle').textContent = `${level.name} · ${level.subtitle}`;
    $('scorecard-rank').textContent = rank;
    $('scorecard-unlock-msg').textContent = unlockedText;
    $('scorecard-score').textContent = String(state.score);
    $('scorecard-integrity').textContent = `${state.integrity}%`;

    const optimalCount = state.waveLog.filter((item) => item.quality === 'optimal').length;
    const partialCount = state.waveLog.filter((item) => item.quality === 'partial').length;
    $('scorecard-early').textContent = `${optimalCount} / ${state.waveLog.length}`;
    $('scorecard-fp').textContent = String(partialCount);

    const tbody = $('scorecard-table-body');
    tbody.innerHTML = '';
    state.waveLog.forEach((entry) => {
      const tr = document.createElement('tr');
      const statusNote =
        entry.quality === 'partial'
          ? `<code>Partial -${entry.penalty}%</code> (${entry.compromisedPart})`
          : '<code>Optimal</code>';
      tr.innerHTML = `
        <td>#${entry.wave}</td>
        <td>${entry.threatTitle}${entry.isPivot ? ' <code>Pivot</code>' : ''}</td>
        <td>Stage ${entry.stageStopped}</td>
        <td><code>${entry.mitreId}</code> ${entry.cardName} · ${statusNote}</td>
        <td>+${entry.points}</td>
      `;
      tbody.appendChild(tr);
    });

    const nextBtn = $('btn-next-level');
    if (level.id < LEVELS.length) {
      nextBtn.style.display = 'inline-flex';
      nextBtn.textContent = `Play Level ${level.id + 1} →`;
    } else {
      nextBtn.style.display = 'none';
    }
  }

  // ==================== CSV / JSON PACKS & INDEXEDDB UI ====================
  function parseCsvRows(csvText) {
    const rows = [];
    let row = [];
    let field = '';
    let inQuotes = false;

    for (let i = 0; i < csvText.length; i += 1) {
      const ch = csvText[i];
      const next = csvText[i + 1];
      if (inQuotes) {
        if (ch === '"' && next === '"') {
          field += '"';
          i += 1;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          field += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        row.push(field.trim());
        field = '';
      } else if (ch === '\n' || ch === '\r') {
        if (ch === '\r' && next === '\n') i += 1;
        row.push(field.trim());
        if (row.some((cell) => cell !== '')) rows.push(row);
        row = [];
        field = '';
      } else {
        field += ch;
      }
    }
    if (field.length > 0 || row.length > 0) {
      row.push(field.trim());
      if (row.some((cell) => cell !== '')) rows.push(row);
    }

    if (rows.length < 2) return [];
    const headers = rows[0].map((h) => h.trim());
    return rows.slice(1).map((vals) => {
      const obj = {};
      headers.forEach((h, idx) => {
        obj[h] = vals[idx] !== undefined ? vals[idx] : '';
      });
      if (typeof obj.isFalsePositive === 'string') {
        obj.isFalsePositive = obj.isFalsePositive.toLowerCase() === 'true';
      }
      return obj;
    });
  }

  function validateImportedQuestions(rawList) {
    if (!Array.isArray(rawList) || rawList.length === 0) {
      return { ok: false, error: 'File contains no question rows.' };
    }
    const validMitreIds = new Set(DEFENSE_CARDS.map((c) => c.id));
    const cleaned = [];

    for (let i = 0; i < rawList.length; i += 1) {
      const item = rawList[i];
      const level = Number(item.level);
      const stage = Number(item.stage);
      const best = String(item.best || item.bestMitigation || '').trim();
      const workable = String(item.workable || item.workableMitigation || '').trim();
      const title = String(item.title || '').trim();
      const description = String(item.description || '').trim();

      if (!(level >= 1 && level <= 5) || !(stage >= 1 && stage <= 5)) {
        return { ok: false, error: `Row ${i + 1}: level and stage must be 1–5.` };
      }
      if (!title || !description) {
        return { ok: false, error: `Row ${i + 1}: title and description are required.` };
      }
      if (!validMitreIds.has(best) || !validMitreIds.has(workable) || best === workable) {
        return { ok: false, error: `Row ${i + 1}: invalid or duplicate MITRE IDs (${best}, ${workable}).` };
      }

      cleaned.push({
        id: item.id || `CSV-${level}-${stage}-${i + 1}`,
        level,
        stage,
        attackType: item.attackType || 'Custom Scenario',
        title,
        indicator: item.indicator || 'Custom Telemetry',
        description,
        best,
        workable,
        compromisedPart: item.compromisedPart || 'Partial residual gap',
        compromiseReason: item.compromiseReason || 'Sub-optimal control selected.',
        isFalsePositive: Boolean(item.isFalsePositive)
      });
    }

    return { ok: true, rows: cleaned };
  }

  async function importPackText(filename, text) {
    const feedbackEl = $('pack-import-feedback');
    try {
      const parsed = filename.toLowerCase().endsWith('.json')
        ? JSON.parse(text)
        : parseCsvRows(text);
      const rowsInput = Array.isArray(parsed) ? parsed : parsed.questions;
      const check = validateImportedQuestions(rowsInput);
      if (!check.ok) {
        feedbackEl.textContent = check.error;
        feedbackEl.className = 'pack-feedback error';
        return false;
      }

      const meta = { name: filename, count: check.rows.length, importedAt: new Date().toISOString() };
      setCustomQuestions(check.rows, meta);
      if (DB) {
        await DB.saveCustomPack({ ...meta, questions: check.rows });
      }
      feedbackEl.textContent = `Loaded "${filename}" (${check.rows.length} validated questions) into IndexedDB!`;
      feedbackEl.className = 'pack-feedback';
      await renderHistoryModal();
      return true;
    } catch (err) {
      feedbackEl.textContent = `Import failed: ${err.message}`;
      feedbackEl.className = 'pack-feedback error';
      return false;
    }
  }

  function downloadBlob(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function exportBankCsv() {
    const rows = exportFlatQuestions();
    const headers = [
      'id',
      'level',
      'stage',
      'attackType',
      'title',
      'indicator',
      'description',
      'best',
      'workable',
      'compromisedPart',
      'compromiseReason',
      'isFalsePositive'
    ];
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const csv = [headers.join(','), ...rows.map((r) => headers.map((h) => esc(r[h])).join(','))].join('\n');
    downloadBlob('KillChainCounter_QuestionBank_500.csv', csv, 'text/csv;charset=utf-8');
  }

  function exportBankJson() {
    const payload = {
      mitigations: DEFENSE_CARDS,
      questions: exportFlatQuestions()
    };
    downloadBlob('KillChainCounter_QuestionBank_500.json', JSON.stringify(payload, null, 2), 'application/json');
  }

  async function renderHistoryModal() {
    const meta = getCustomPackMeta();
    const packStatus = $('pack-status-text');
    if (packStatus) {
      packStatus.textContent = meta
        ? `Source: ${state.dataSource} · Custom Pack Active: "${meta.name}" (${meta.count} scenarios prioritized).`
        : `Source: ${state.dataSource} · 500-question bank ready.`;
    }

    const statsEl = $('mitre-stats-list');
    const historyBody = $('history-table-body');
    if (!DB) return;

    const [stats, history] = await Promise.all([DB.getMitigationStats(), DB.getMatchHistory(20)]);

    if (statsEl) {
      statsEl.innerHTML = '';
      if (stats.length === 0) {
        statsEl.innerHTML = '<span class="pack-status">Play matches to record per-MITRE accuracy in IndexedDB.</span>';
      } else {
        stats
          .sort((a, b) => b.optimal + b.partial + b.mismatch - (a.optimal + a.partial + a.mismatch))
          .forEach((s) => {
            const chip = document.createElement('span');
            chip.className = 'stat-chip';
            chip.textContent = `${s.mitreId}: ${s.optimal}✓ / ${s.partial}~ / ${s.mismatch}✗`;
            statsEl.appendChild(chip);
          });
      }
    }

    if (historyBody) {
      historyBody.innerHTML = '';
      if (history.length === 0) {
        historyBody.innerHTML = '<tr><td colspan="6">No completed matches recorded in IndexedDB yet.</td></tr>';
      } else {
        history.forEach((m) => {
          const tr = document.createElement('tr');
          const dateStr = m.timestamp ? new Date(m.timestamp).toLocaleString() : '-';
          tr.innerHTML = `
            <td>${dateStr}</td>
            <td>${m.levelName}</td>
            <td><code>${m.outcome}</code></td>
            <td>${m.score}</td>
            <td>${m.integrity}%</td>
            <td>${m.optimalCount} / ${m.partialCount}</td>
          `;
          historyBody.appendChild(tr);
        });
      }
    }
  }

  async function openHistoryModal() {
    $('pack-import-feedback').textContent = '';
    await renderHistoryModal();
    $('modal-history').classList.remove('hidden');
  }

  function closeHistoryModal() {
    $('modal-history').classList.add('hidden');
  }

  async function initIndexedDb() {
    if (!DB) return;
    const savedPack = await DB.getCustomPack();
    if (savedPack && Array.isArray(savedPack.questions) && savedPack.questions.length > 0) {
      setCustomQuestions(savedPack.questions, {
        name: savedPack.name || 'Saved Pack',
        count: savedPack.questions.length
      });
    }
  }

  function bindEvents() {
    $('btn-start-game').addEventListener('click', () => {
      renderLevelSelector();
      showScreen('screen-levels');
    });

    $('btn-open-rules').addEventListener('click', openRulesModal);
    $('btn-home-rules').addEventListener('click', openRulesModal);
    $('btn-levels-rules').addEventListener('click', openRulesModal);
    $('btn-game-rules').addEventListener('click', openRulesModal);
    $('btn-close-rules').addEventListener('click', closeRulesModal);
    $('btn-demo-unlock').addEventListener('click', toggleDemoUnlock);

    $('btn-open-history').addEventListener('click', openHistoryModal);
    $('btn-close-history').addEventListener('click', closeHistoryModal);
    $('modal-history').addEventListener('click', (event) => {
      if (event.target === $('modal-history')) closeHistoryModal();
    });

    $('input-pack-file').addEventListener('change', (event) => {
      const file = event.target.files && event.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => importPackText(file.name, String(reader.result || ''));
      reader.readAsText(file);
      event.target.value = '';
    });

    $('btn-download-csv').addEventListener('click', exportBankCsv);
    $('btn-download-json').addEventListener('click', exportBankJson);

    $('btn-reset-pack').addEventListener('click', async () => {
      clearCustomQuestions();
      if (DB) await DB.clearCustomPack();
      $('pack-import-feedback').textContent = 'Restored default 500-question bank.';
      $('pack-import-feedback').className = 'pack-feedback';
      await renderHistoryModal();
    });

    $('btn-clear-history').addEventListener('click', async () => {
      if (DB) {
        await DB.clearMatchHistory();
        await DB.clearMitigationStats();
      }
      await renderHistoryModal();
    });

    $('modal-rules').addEventListener('click', (event) => {
      if (event.target === $('modal-rules')) closeRulesModal();
    });

    $('btn-levels-home').addEventListener('click', () => showScreen('screen-home'));
    $('btn-scorecard-home').addEventListener('click', () => showScreen('screen-home'));

    $('btn-back-levels').addEventListener('click', () => {
      renderLevelSelector();
      showScreen('screen-levels');
    });
    $('btn-scorecard-levels').addEventListener('click', () => {
      renderLevelSelector();
      showScreen('screen-levels');
    });
    $('btn-scorecard-select').addEventListener('click', () => {
      renderLevelSelector();
      showScreen('screen-levels');
    });

    $('btn-pause').addEventListener('click', togglePause);
    $('btn-resume').addEventListener('click', togglePause);
    $('btn-restart').addEventListener('click', restartCurrentLevel);
    $('btn-end-turn').addEventListener('click', handleEndTurn);
    $('btn-retry-level').addEventListener('click', restartCurrentLevel);
    $('btn-gameover-levels').addEventListener('click', () => {
      closeGameOverModal();
      renderLevelSelector();
      showScreen('screen-levels');
    });

    $('btn-replay-level').addEventListener('click', () => startLevel(state.currentLevelId));
    $('btn-next-level').addEventListener('click', () => {
      if (state.currentLevelId < LEVELS.length) {
        startLevel(state.currentLevelId + 1);
      }
    });
    $('btn-export-report').addEventListener('click', exportMarkdownReport);
    $('btn-print-report').addEventListener('click', () => window.print());

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !$('modal-rules').classList.contains('hidden')) {
        closeRulesModal();
        return;
      }

      if (!$('screen-game').classList.contains('active')) return;
      if (!$('modal-rules').classList.contains('hidden')) return;
      if (!$('modal-gameover').classList.contains('hidden')) return;

      if (event.key === 'p' || event.key === 'P') {
        event.preventDefault();
        togglePause();
        return;
      }

      if (state.isPaused) return;

      if (['1', '2', '3', '4'].includes(event.key) && !state.threatNeutralized) {
        const card = state.hand[Number(event.key) - 1];
        if (card) playDefenseCard(card.id);
      } else if ((event.key === 'Enter' || event.key === ' ') && state.threatNeutralized) {
        event.preventDefault();
        handleEndTurn();
      }
    });
  }

  async function loadExternalDataFiles() {
    if (window.location.protocol === 'file:') {
      state.dataSource = 'Local JS (file:// offline)';
      return;
    }
    try {
      const [mitRes, csvRes] = await Promise.all([
        window.fetch('./data/mitigations.json', { cache: 'no-store' }),
        window.fetch('./data/questions_500.csv', { cache: 'no-store' })
      ]);
      if (!mitRes.ok || !csvRes.ok) {
        state.dataSource = 'Local JS (fetch fallback)';
        return;
      }
      const mitigationsJson = await mitRes.json();
      const csvText = await csvRes.text();
      const questionRows = parseCsvRows(csvText);
      const hydrated = hydrateExternalBank(mitigationsJson, questionRows);
      if (hydrated) {
        state.dataSource = 'Live JSON + CSV (fetch)';
      }
    } catch (_err) {
      state.dataSource = 'Local JS (fetch fallback)';
    }
  }

  let bootPromise = null;
  async function bootGame() {
    await loadExternalDataFiles();
    await initIndexedDb();
    renderLevelSelector();
  }

  bindEvents();
  renderLevelSelector();
  bootPromise = bootGame();

  window.KCC_DEBUG = {
    getState: () => {
      const threat = getCurrentThreat();
      return {
        currentLevelId: state.currentLevelId,
        currentPhase: state.currentPhase,
        killChainStage: state.killChainStage,
        integrity: state.integrity,
        score: state.score,
        encounterIndex: state.encounterIndex,
        pivotsRemaining: state.pivotsRemaining,
        threatNeutralized: state.threatNeutralized,
        resolutionQuality: state.resolutionQuality,
        playedCard: state.playedCard ? { id: state.playedCard.card.id, outcome: state.playedCard.outcome } : null,
        timeLeft: state.timeLeft,
        timeLimitSec: getCurrentLevel().timeLimitSec,
        isPaused: state.isPaused,
        demoUnlockAll: state.demoUnlockAll,
        dataSource: state.dataSource,
        unlockedLevel: state.progress.unlockedLevel,
        bestMitigation: threat ? threat.bestMitigation : null,
        workableMitigation: threat ? threat.workableMitigation : null,
        isFalsePositive: threat ? threat.isFalsePositive : false,
        track: threat ? threat.track : null,
        matchTrack: state.matchContext ? state.matchContext.track : null,
        matchHost: state.matchContext ? state.matchContext.vars.host : null,
        customPackMeta: getCustomPackMeta(),
        handIds: state.hand.map((c) => c.id),
        feedback: { ...state.feedback }
      };
    },
    bootReady: () => bootPromise,
    startLevel,
    importPackText,
    expireLevelTimer: () => {
      state.timeLeft = 0;
      renderTimer();
      openGameOverModal('Level timer expired (00:00) before all CampusNet phases were secured.');
    }
  };
})();
