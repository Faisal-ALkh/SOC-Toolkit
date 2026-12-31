export function isShareableUrl(value: string): boolean;
export function publicHost(name: string): boolean;
export function embeddedUrls(u: URL): string[];
export function urlScope(
  value: string,
):
  | { kind: "Full URL" | "Sanitized URL"; target: string }
  | { kind: "Host only"; target?: undefined };
