/**
 * Kill Chain Counter - Level & Encounter Builder (cards.js)
 * Connects all 44 MITRE ATT&CK Enterprise Mitigations with the 500-Question Bank.
 */

window.GAME_DATA = (() => {
  const KILL_CHAIN_STAGES = [
    { stage: 1, name: 'Reconnaissance', shortName: 'Recon', multiplier: 3, damage: 15 },
    { stage: 2, name: 'Delivery', shortName: 'Delivery', multiplier: 3, damage: 15 },
    { stage: 3, name: 'Exploitation', shortName: 'Exploit', multiplier: 2, damage: 25 },
    { stage: 4, name: 'Privilege Escalation', shortName: 'PrivEsc', multiplier: 2, damage: 25 },
    { stage: 5, name: 'Actions on Objectives', shortName: 'Objectives', multiplier: 1, damage: 35 }
  ];

  const DEFENSE_CARDS = window.MITRE_MITIGATIONS || [];
  const {
    QUESTION_BANK,
    createMatchContext,
    pickDynamicQuestion,
    setCustomQuestions,
    clearCustomQuestions,
    getCustomPackMeta,
    hydrateQuestionsFromRows,
    exportFlatQuestions
  } = window.QUESTION_DATA;

  function hydrateExternalBank(mitigationsArr, questionRows) {
    if (Array.isArray(mitigationsArr) && mitigationsArr.length > 0) {
      DEFENSE_CARDS.splice(0, DEFENSE_CARDS.length, ...mitigationsArr);
    }
    return hydrateQuestionsFromRows(questionRows);
  }

  const LEVELS = [
    {
      id: 1,
      name: 'Level 1: Security Hygiene',
      difficulty: 'Foundational',
      subtitle: 'All 5 Phases · Familiar Terms',
      attackerPivots: 3,
      timeLimitSec: 420,
      description:
        'Tests all 5 Kill Chain phases using familiar sysadmin wording. Red Team adapts up to 3 times when blocked; pick the optimal MITRE card to avoid partial compromise.',
      threats: QUESTION_BANK[1][1].slice(0, 8)
    },
    {
      id: 2,
      name: 'Level 2: Recon & Validation',
      difficulty: 'Intermediate',
      subtitle: 'All 5 Phases · Triage Focus',
      attackerPivots: 4,
      timeLimitSec: 450,
      description:
        'Tests all 5 phases with scanner correlation, backport verification, and 4 attacker strategy pivots.',
      threats: QUESTION_BANK[2][1].slice(0, 9)
    },
    {
      id: 3,
      name: 'Level 3: Exploitation & Persistence',
      difficulty: 'Challenging',
      subtitle: 'All 5 Phases · Technical Depth',
      attackerPivots: 5,
      timeLimitSec: 480,
      description:
        'Tests all 5 phases with 5 attacker strategy pivots, introducing protocol, parser, and host-persistence trade-offs.',
      threats: QUESTION_BANK[3][1].slice(0, 10)
    },
    {
      id: 4,
      name: 'Level 4: Lateral Movement & Evasion',
      difficulty: 'Hard',
      subtitle: 'All 5 Phases · Advanced TTPs',
      attackerPivots: 6,
      timeLimitSec: 510,
      description:
        'Tests all 5 phases with 6 attacker strategy pivots and advanced architectural terminology across AD, containers, and memory integrity.',
      threats: QUESTION_BANK[4][1].slice(0, 11)
    },
    {
      id: 5,
      name: 'Level 5: Operation CampusNet (Boss)',
      difficulty: 'Expert',
      subtitle: 'All 5 Phases · Dense SOC Briefs',
      attackerPivots: 7,
      timeLimitSec: 540,
      description:
        'Final 5-phase gauntlet with 7 attacker pivots and dense multi-clause telemetry requiring careful reading to separate optimal from partial controls.',
      threats: QUESTION_BANK[5][1].slice(0, 12)
    }
  ];

  /**
   * Builds a randomized full-5-phase encounter sequence for the given level.
   * Each level visits Stages 1..5 in order, inserting `attackerPivots` alternate
   * attack strategies across the phases (drawn from 20 questions/phase without repeats).
   */
  function buildLevelThreats(levelId) {
    const level = LEVELS.find((l) => l.id === levelId) || LEVELS[0];
    const phaseCounts = [1, 1, 1, 1, 1];
    let pivotsRemaining = level.attackerPivots;

    // Distribute attacker strategy pivots across phases 1..5
    while (pivotsRemaining > 0) {
      const idx = Math.floor(Math.random() * 5);
      // Cap single-phase streak at 3 so pacing stays crisp
      if (phaseCounts[idx] < 3) {
        phaseCounts[idx] += 1;
        pivotsRemaining -= 1;
      }
    }

    const encounters = [];
    const usedBaseIds = new Set();
    const matchContext = createMatchContext();
    let pivotNumber = 0;

    for (let stage = 1; stage <= 5; stage += 1) {
      const totalInStage = phaseCounts[stage - 1];
      for (let attempt = 1; attempt <= totalInStage; attempt += 1) {
        const q = pickDynamicQuestion(level.id, stage, usedBaseIds, matchContext);
        usedBaseIds.add(q.baseId);
        const isPivot = attempt > 1;
        if (isPivot) pivotNumber += 1;
        encounters.push({
          ...q,
          isPivot,
          pivotNumber: isPivot ? pivotNumber : 0,
          phaseAttempt: attempt,
          phaseTotalAttempts: totalInStage
        });
      }
    }

    return encounters;
  }

  return {
    KILL_CHAIN_STAGES,
    DEFENSE_CARDS,
    LEVELS,
    buildLevelThreats,
    createMatchContext,
    pickDynamicQuestion,
    setCustomQuestions,
    clearCustomQuestions,
    getCustomPackMeta,
    hydrateExternalBank,
    exportFlatQuestions
  };
})();
