import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

if (typeof document !== "undefined") {
  afterEach(() => cleanup());

  HTMLDivElement.prototype.scrollTo = function scrollTo() {};
  HTMLCanvasElement.prototype.getContext = function getContext() {
    return {
      clearRect() {},
      createLinearGradient() {
        return { addColorStop() {} };
      },
      fillRect() {},
    };
  } as unknown as HTMLCanvasElement["getContext"];
}
