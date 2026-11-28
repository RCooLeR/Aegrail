import { Select } from "@rcooler/react-ui";
import { useId } from "react";
import type { TrafficTimeframe } from "../types";
import { isTrafficTimeframe, trafficTimeframeLabel, trafficTimeframeOptions } from "../utils/trafficTimeframes";
import { Spinner } from "./UiIcon";

/** The traffic window as a labelled select, with a spinner while that window loads. */
export function TrafficTimeframeSelect({
  loading,
  onChange,
  value
}: {
  loading: boolean;
  onChange: (value: TrafficTimeframe) => void;
  value: TrafficTimeframe;
}) {
  const id = useId();
  return (
    <div className="inline-field" aria-busy={loading}>
      <label htmlFor={id} className="mu sm b">Timeframe</label>
      <Select id={id} value={value} onChange={(event) => {
        if (isTrafficTimeframe(event.target.value)) onChange(event.target.value);
      }}>
        {trafficTimeframeOptions.map((option) => (
          <option key={option.value} value={option.value}>{option.label}</option>
        ))}
      </Select>
      {loading && <span className="mu sm hd" style={{ gap: 6 }}><Spinner small />Loading {trafficTimeframeLabel(value).toLowerCase()}</span>}
    </div>
  );
}
