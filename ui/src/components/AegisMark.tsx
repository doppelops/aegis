import { useId } from 'react';

/**
 * Aegis brand mark: two segmented rings that turn slowly in opposite directions around a hexagon.
 * Same shapes and colours as docs/assets/aegis-mark.svg. Motion stops when the visitor asks for
 * reduced motion.
 */
export function AegisMark({ size = 24, animated = true }: { size?: number; animated?: boolean }) {
  const id = useId().replace(/:/g, '');
  const outer = `aegis-ring-outer-${id}`;
  const inner = `aegis-ring-inner-${id}`;
  return (
    <svg viewBox="0 0 100 100" width={size} height={size} role="img" aria-label="Aegis" style={{ flexShrink: 0 }}>
      <style>{`
        .${outer},.${inner}{transform-box:fill-box;transform-origin:center}
        ${animated ? `.${outer}{animation:aegis-spin 40s linear infinite}.${inner}{animation:aegis-spin 28s linear infinite reverse}` : ''}
        @keyframes aegis-spin{to{transform:rotate(360deg)}}
        @media (prefers-reduced-motion: reduce){.${outer},.${inner}{animation:none}}
      `}</style>
      <g fill="none" stroke="#13917f" strokeWidth="7.3">
        <g className={outer}>
          <circle cx="50" cy="50" r="34.9" pathLength="300" strokeDasharray="90 10" transform="rotate(-84 50 50)" />
        </g>
        <g className={inner}>
          <circle cx="50" cy="50" r="20.2" pathLength="200" strokeDasharray="88.5 11.5" transform="rotate(10.4 50 50)" />
        </g>
      </g>
      <polygon fill="#2fcf8f" points="50,39.8 58.83,44.9 58.83,55.1 50,60.2 41.17,55.1 41.17,44.9" />
    </svg>
  );
}
