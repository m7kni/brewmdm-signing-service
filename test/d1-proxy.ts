/** Proxy `target` with explicit property `overrides`, binding forwarded methods to `target`. */
export function forwardProxy<T extends object>(
  target: T,
  overrides: Record<PropertyKey, unknown>,
): T {
  return new Proxy(target, {
    get(inner, property) {
      if (Object.hasOwn(overrides, property)) return Reflect.get(overrides, property);
      const value = Reflect.get(inner, property);
      return typeof value === "function" ? value.bind(inner) : value;
    },
  });
}
