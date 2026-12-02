export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD" | "TRACE";

export interface ApiOperation {
  method: HttpMethod;
  path: string;
  securitySchemes: string[];
  securityDeclared: boolean;
  idParameters: string[];
}

export interface HarOperation {
  method: string;
  path: string;
}

export interface ApiIntelligence {
  operations: ApiOperation[];
  operationsWithOptionalSecurity: ApiOperation[];
  operationsWithIdParameters: ApiOperation[];
  shadowOperations: HarOperation[];
}

const HTTP_METHODS = new Set<HttpMethod>(["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"]);
const ID_PARAMETER = /(?:^id$|(?:^|[_-])id$|id(?:$|[_-])|resource(?:[_-]?id)?$|object(?:[_-]?id)?$)/i;

function safeArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function parseOpenApiOperations(spec: unknown): ApiOperation[] {
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) return [];
  const root = spec as Record<string, unknown>;
  const paths = root.paths;
  if (!paths || typeof paths !== "object" || Array.isArray(paths)) return [];
  const inheritedSecurity = Array.isArray(root.security) ? root.security : [];
  const output: ApiOperation[] = [];

  for (const [path, rawPathItem] of Object.entries(paths as Record<string, unknown>)) {
    if (!rawPathItem || typeof rawPathItem !== "object" || Array.isArray(rawPathItem)) continue;
    const pathItem = rawPathItem as Record<string, unknown>;
    const pathParameters = safeArray(pathItem.parameters);
    for (const [rawMethod, rawOperation] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase() as HttpMethod;
      if (!HTTP_METHODS.has(method) || !rawOperation || typeof rawOperation !== "object" || Array.isArray(rawOperation)) continue;
      const operation = rawOperation as Record<string, unknown>;
      const hasOperationSecurity = Object.prototype.hasOwnProperty.call(operation, "security");
      const security = hasOperationSecurity
        ? safeArray(operation.security)
        : inheritedSecurity;
      const securityAlternatives = security.map((requirement) =>
        requirement && typeof requirement === "object" && !Array.isArray(requirement)
          ? Object.keys(requirement as Record<string, unknown>)
          : null,
      );
      const schemes = securityAlternatives.flatMap((alternative) => alternative ?? []);
      const parameters = [...pathParameters, ...safeArray(operation.parameters)];
      const idParameters = parameters.flatMap((parameter) => {
        if (!parameter || typeof parameter !== "object" || Array.isArray(parameter)) return [];
        const name = (parameter as Record<string, unknown>).name;
        return typeof name === "string" && ID_PARAMETER.test(name) ? [name] : [];
      });
      for (const match of path.matchAll(/\{([^{}]+)\}/g)) {
        if (ID_PARAMETER.test(match[1])) idParameters.push(match[1]);
      }
      output.push({
        method,
        path,
        securitySchemes: [...new Set(schemes)].sort(),
        // OpenAPI security entries are alternatives (logical OR); an empty object permits
        // anonymous access even when another alternative names an auth scheme.
        securityDeclared: securityAlternatives.length > 0 && securityAlternatives.every((alternative) => (alternative?.length ?? 0) > 0),
        idParameters: [...new Set(idParameters)].sort(),
      });
    }
  }
  return output;
}

export function parseHarOperations(har: unknown): HarOperation[] {
  if (!har || typeof har !== "object" || !Array.isArray((har as any).log?.entries)) return [];
  const unique = new Map<string, HarOperation>();
  for (const entry of (har as any).log.entries) {
    const method = String(entry?.request?.method || "").toUpperCase();
    const rawUrl = String(entry?.request?.url || "");
    if (!method || !rawUrl) continue;
    try {
      const path = new URL(rawUrl, "https://local.invalid").pathname || "/";
      const operation = { method, path };
      unique.set(`${method} ${path}`, operation);
    } catch {
      // Malformed URLs are excluded from comparison rather than treated as shadow endpoints.
    }
  }
  return [...unique.values()].sort((a, b) => `${a.method} ${a.path}`.localeCompare(`${b.method} ${b.path}`));
}

function matchesPathTemplate(template: string, actual: string): boolean {
  const escaped = template.split("/").map((segment) =>
    /^\{[^{}]+\}$/.test(segment)
      ? "[^/]+"
      : segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
  ).join("/");
  return new RegExp(`^${escaped}/?$`).test(actual);
}

export function analyzeApiIntelligence(spec: unknown, har: unknown): ApiIntelligence {
  const operations = parseOpenApiOperations(spec);
  const harOperations = parseHarOperations(har);
  const shadowOperations = harOperations.filter(({ method, path }) =>
    !operations.some((operation) => operation.method === method && matchesPathTemplate(operation.path, path)),
  );
  return {
    operations,
    operationsWithOptionalSecurity: operations.filter((operation) => !operation.securityDeclared),
    operationsWithIdParameters: operations.filter((operation) => operation.idParameters.length > 0),
    shadowOperations,
  };
}
