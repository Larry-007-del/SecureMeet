export const ROLE_LEVELS = {
  ADMIN: 1,
  MANAGER: 2,
  STAFF: 3,
  GUEST: 4,
};

export const ROLE_NAMES = {
  1: 'Admin / CEO / Board',
  2: 'Manager / HOD',
  3: 'Staff / Member',
  4: 'Guest / Intern',
};

export function getRoleName(level) {
  return ROLE_NAMES[level] || ROLE_NAMES[ROLE_LEVELS.GUEST];
}

export function canViewAudio(roleLevel) {
  return roleLevel === ROLE_LEVELS.ADMIN;
}

export function canViewTranscript(roleLevel) {
  return roleLevel === ROLE_LEVELS.ADMIN;
}

export function canEditMinutes(roleLevel) {
  return roleLevel <= ROLE_LEVELS.MANAGER;
}

export function canRedactManually(roleLevel) {
  return roleLevel === ROLE_LEVELS.ADMIN;
}

export function canApproveDisclosure(roleLevel) {
  return roleLevel === ROLE_LEVELS.ADMIN;
}

export function canRollback(roleLevel) {
  return roleLevel === ROLE_LEVELS.ADMIN;
}

/**
 * Determine whether a user with `roleLevel` can see the unredacted text
 * of a redaction tagged with `sensitivityLevel`.
 * - Level 1 (Admin/CEO): sees all unredacted content.
 * - Level 2 (Manager/HOD): sees items with sensitivityLevel >= 3 only if allowed;
 *   by convention here, lower sensitivity numbers are MORE secret:
 *   sensitivity 1 = Board/Admin only (hidden from L2, L3, L4)
 *   sensitivity 2 = Manager+ (hidden from L3, L4)
 *   sensitivity 3 = Staff+ (hidden from L4)
 */
export function canSeeOriginalByRole(roleLevel, sensitivityLevel) {
  return Number(roleLevel) <= Number(sensitivityLevel);
}
