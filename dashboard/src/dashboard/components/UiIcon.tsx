// Icons of the dashboard: web-kit's set, plus the few it does not have yet (refresh, copy, bot,
// spinner), drawn the same way. The local ones are proposed for web-kit and go once it ships them.
import { Icon, cx, type IconName } from "@rcooler/react-ui";

const localIcons = {
  refresh: ["M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"],
  copy: ["M9 9h11v11H9zM5 15V4h11"],
  bot: ["M12 3v3M6 8h12v10H6zM9.5 13h.01M14.5 13h.01M3 12v3M21 12v3"],
  spinner: ["M12 3a9 9 0 1 0 9 9"]
} as const satisfies Record<string, readonly string[]>;

export type LocalIconName = keyof typeof localIcons;

/** A web-kit icon name or one of the dashboard's local icons. */
export type UiIconName = IconName | LocalIconName;

function isLocalIcon(name: UiIconName): name is LocalIconName {
  return Object.hasOwn(localIcons, name);
}

/** Draws an icon of either set in the kit's `.i` style; `spin` turns it while something loads. */
export function UiIcon({ name, small, spin, title }: { name: UiIconName; small?: boolean; spin?: boolean; title?: string }) {
  if (!isLocalIcon(name)) {
    return <Icon name={name} {...(small ? { small } : {})} {...(spin ? { className: "spin" } : {})} {...(title === undefined ? {} : { title })} />;
  }
  return (
    <svg
      className={cx("i", small && "s", spin && "spin")}
      viewBox="0 0 24 24"
      aria-hidden={title === undefined ? true : undefined}
      role={title === undefined ? undefined : "img"}
    >
      {title !== undefined && <title>{title}</title>}
      {localIcons[name].map((d) => <path key={d} d={d} />)}
    </svg>
  );
}

/** The busy indicator of buttons and loading blocks. */
export function Spinner({ small }: { small?: boolean }) {
  return <UiIcon name="spinner" small={small} spin />;
}
