declare module "@barba/core" {
  export interface BarbaContainerData {
    container: HTMLElement;
    namespace?: string;
    html?: string;
    url?: { path?: string; href?: string };
  }

  export interface BarbaTransitionData {
    current: BarbaContainerData;
    next: BarbaContainerData;
    trigger?: HTMLElement | string;
  }

  export interface BarbaTransitionRule {
    name?: string;
    from?: { namespace?: string[] | string; route?: string[] };
    to?: { namespace?: string[] | string; route?: string[] };
    sync?: boolean;
    once?: (data: BarbaTransitionData) => void | Promise<void> | (() => void);
    beforeLeave?: (data: BarbaTransitionData) => void | Promise<void>;
    leave?: (data: BarbaTransitionData) => void | Promise<void>;
    afterLeave?: (data: BarbaTransitionData) => void | Promise<void>;
    beforeEnter?: (data: BarbaTransitionData) => void | Promise<void>;
    enter?: (data: BarbaTransitionData) => void | Promise<void>;
    afterEnter?: (data: BarbaTransitionData) => void | Promise<void>;
  }

  export interface BarbaPreventData {
    el?: HTMLAnchorElement | HTMLElement | null;
    event?: Event;
    href?: string;
  }

  export interface BarbaInitOptions {
    debug?: boolean;
    preventRunning?: boolean;
    sync?: boolean;
    cacheIgnore?: boolean;
    prevent?: (data: BarbaPreventData) => boolean;
    transitions?: BarbaTransitionRule[];
  }

  const barba: {
    init: (options?: BarbaInitOptions) => void;
    go: (href: string) => void;
    destroy?: () => void;
  };

  export default barba;
}
