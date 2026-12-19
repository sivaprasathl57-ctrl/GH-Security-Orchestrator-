import { createContext, useContext } from 'react';

export interface ValleyController {
  startHoverTransition: () => void;
  stopHoverTransition: () => void;
}

export interface ValleyContextValue extends ValleyController {
  registerController: (controller: ValleyController | null) => void;
}

export const ValleyContext = createContext<ValleyContextValue | null>(null);

export function useValleyControls(): ValleyController {
  const ctx = useContext(ValleyContext);
  if (!ctx) {
    return {
      startHoverTransition: () => {},
      stopHoverTransition: () => {},
    };
  }
  return {
    startHoverTransition: ctx.startHoverTransition,
    stopHoverTransition: ctx.stopHoverTransition,
  };
}

export function useRegisterValleyController() {
  const ctx = useContext(ValleyContext);
  return ctx?.registerController;
}
