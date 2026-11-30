// The Aegrail mark ("A. Trail peak"; master files shared with the marketing site). Only the two
// master files are used: the ink tile on light pages and the surface tile on dark ones.
import markOnDarkUrl from "../../assets/logo/aegrail-mark-on-dark.svg";
import markUrl from "../../assets/logo/aegrail-mark.svg";

/**
 * The mark for AppShell's brand and phone top bar. Both files are rendered and styles.css shows the
 * one that matches the shell's theme, so the mark follows the theme switch without a prop.
 */
export function AegrailMark() {
  return (
    <>
      <img className="logo logo-light" src={markUrl} alt="" />
      <img className="logo logo-dark" src={markOnDarkUrl} alt="" />
    </>
  );
}

/** The mark at a set size outside the shell, such as the sign-in screen. */
export function AegrailMarkFull({ dark, size = 56 }: { dark: boolean; size?: number }) {
  return <img className="logo" src={dark ? markOnDarkUrl : markUrl} width={size} height={size} alt="" />;
}
