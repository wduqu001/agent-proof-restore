/** Replaces CloudFormation references with real values. Throws on anything it cannot replace, so no policy is tested half-filled. */
export function resolveTemplate(node: unknown, values: Record<string, string>): unknown {
  if (Array.isArray(node)) return node.map((n) => resolveTemplate(n, values));
  if (typeof node !== 'object' || node === null) return node;
  const lookup = (name: string) => {
    if (!Object.hasOwn(values, name)) throw new Error(`The template refers to ${name}, which has no test value.`);
    return values[name]!;
  };
  const entries = Object.entries(node);
  const [key, value] = entries[0] ?? [];
  if (entries.length === 1 && key === 'Ref') return lookup(value as string);
  if (entries.length === 1 && key === 'Fn::GetAtt') return lookup((value as string[]).join('.'));
  if (entries.length === 1 && key === 'Fn::Join') {
    const [separator, parts] = value as [string, unknown[]];
    return parts.map((p) => resolveTemplate(p, values)).join(separator);
  }
  if (entries.length === 1 && key?.startsWith('Fn::')) throw new Error(`The template uses ${key}, which this test cannot fill in.`);
  return Object.fromEntries(entries.map(([k, v]) => [k, resolveTemplate(v, values)]));
}
