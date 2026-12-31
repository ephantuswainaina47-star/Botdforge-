// The creator keeps 80%, rounded down to the cent. The platform keeps the rest.
export function split(totalCents) {
  const creator = Math.floor((totalCents * 80) / 100);
  return { total: totalCents, creator, platform: totalCents - creator };
}
