// Single bundle entry so tests import the SAME modules the app renders with
// (one shared React, one shared MUI and one shared Emotion instance).
import React from "react";
import createCache from "@emotion/cache";
import { CacheProvider } from "@emotion/react";
import TimelineWorkspace from "../../src/components/TimelineWorkspace.jsx";

// Emotion only auto-creates a default cache in browsers (`typeof HTMLElement`),
// so server rendering must provide an explicit cache — same as MUI's SSR docs.
const cache = createCache({ key: "dfis-test" });

export { default as TimelineWorkspace } from "../../src/components/TimelineWorkspace.jsx";

/** TimelineWorkspace wrapped in the Emotion CacheProvider SSR requires. */
export function renderTimelineWorkspace(props) {
  return React.createElement(
    CacheProvider,
    { value: cache },
    React.createElement(TimelineWorkspace, props)
  );
}

export {
  belongsToCase,
  filterTimelineForCase,
  createLoadSequencer,
} from "../../src/utils/caseTimeline.js";
