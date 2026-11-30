export const dashboardLocale = document.documentElement.lang || "en";
export const formatCount = new Intl.NumberFormat(dashboardLocale).format;

const wholeBytes = new Intl.NumberFormat(dashboardLocale, { maximumFractionDigits: 0 });
const scaledBytes = new Intl.NumberFormat(dashboardLocale, { maximumFractionDigits: 1 });
const byteUnits = ["B", "KB", "MB", "GB", "TB"];

export function formatBytes(value: number) {
  if (!Number.isFinite(value) || value <= 0) return "0 B";
  const index = Math.max(0, Math.min(Math.floor(Math.log(value) / Math.log(1024)), byteUnits.length - 1));
  const formatter = index === 0 ? wholeBytes : scaledBytes;
  return `${formatter.format(value / 1024 ** index)} ${byteUnits[index]}`;
}
