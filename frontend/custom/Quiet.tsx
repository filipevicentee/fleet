// CUSTOM: core. Keeps a problem in one of our small pieces from breaking the Fleet screen
// around it: if it fails to render, it shows nothing. In its own file so that using it
// does not pull a whole feature into another screen's bundle.
import React from "react";

class Quiet extends React.Component<
  { children: React.ReactNode },
  { failed: boolean }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    const { failed } = this.state;
    const { children } = this.props;
    return failed ? null : children;
  }
}

export default Quiet;
