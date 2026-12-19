import React, { useRef, useCallback } from 'react';
import { ValleyContext, type ValleyController } from './valleyHooks';

export function ValleyProvider({ children }: { children: React.ReactNode }) {
  const controllerRef = useRef<ValleyController | null>(null);

  const registerController = useCallback((controller: ValleyController | null) => {
    controllerRef.current = controller;
  }, []);

  const startHoverTransition = useCallback(() => {
    controllerRef.current?.startHoverTransition();
  }, []);

  const stopHoverTransition = useCallback(() => {
    controllerRef.current?.stopHoverTransition();
  }, []);

  return (
    <ValleyContext.Provider
      value={{ registerController, startHoverTransition, stopHoverTransition }}
    >
      {children}
    </ValleyContext.Provider>
  );
}
