// The Aegrail mark ("A. Trail peak"; master files shared with the marketing site). The glyph is
// drawn inline so web-kit's .mark tile can colour it; the full marks are the master SVG files.
import markOnDarkUrl from "../../assets/logo/aegrail-mark-on-dark.svg";
import markUrl from "../../assets/logo/aegrail-mark.svg";

/** The glyph for AppShell's mark tile: the master aegrail-glyph.svg, in the tile's ink colour. */
export function AegrailMark() {
  return (
    <svg className="logo" viewBox="0 0 40 40" aria-hidden="true">
      <path d="M10 30 L20 10 L30 30" fill="none" stroke="currentColor" strokeWidth="3.4" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M7.5 27.2 L32.5 18.8" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" opacity="0.55" />
      <circle cx="28" cy="20.3" r="2.6" fill="currentColor" />
    </svg>
  );
}

/** The full mark for 48 px and up: the ink tile on light pages, the surface tile on dark ones. */
export function AegrailMarkFull({ dark, size = 56 }: { dark: boolean; size?: number }) {
  return <img className="logo" src={dark ? markOnDarkUrl : markUrl} width={size} height={size} alt="" />;
}
