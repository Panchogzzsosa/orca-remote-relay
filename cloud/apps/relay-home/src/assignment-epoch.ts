// A home relay is a single cell that never moves, so its assignment epoch never
// changes. The director returns it and every host hello must carry it.
export const RELAY_HOME_ASSIGNMENT_EPOCH = 1
