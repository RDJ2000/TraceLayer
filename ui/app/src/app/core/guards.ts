import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { Store } from './store';

/** Case screens need an open case. After a reload, try to bring back the last one; otherwise go home. */
export const caseGuard: CanActivateFn = async () => {
  const store = inject(Store);
  const router = inject(Router);
  return (await store.restore()) ? true : router.parseUrl('/cases');
};
