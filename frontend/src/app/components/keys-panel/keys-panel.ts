import { Component, inject, input, output, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { Vault, VaultKey } from '../../services/vault';

@Component({
  selector: 'app-keys-panel',
  imports: [FormsModule],
  templateUrl: './keys-panel.html',
  styleUrl: './keys-panel.css',
})
export class KeysPanel {
  private readonly vault = inject(Vault);

  readonly keys = input<VaultKey[]>([]);
  readonly selectedKeyId = input<string>('');
  readonly keyCreated = output<VaultKey>();
  readonly keySelected = output<string>();

  protected password = '';
  protected confirmPassword = '';
  protected readonly busy = signal(false);
  protected readonly error = signal('');

  protected generateKey(): void {
    this.error.set('');
    if (!this.password) {
      this.error.set('Enter a password for the private key.');
      return;
    }
    if (this.password !== this.confirmPassword) {
      this.error.set('Passwords do not match.');
      return;
    }

    this.busy.set(true);
    this.vault.createKey(this.password).subscribe({
      next: (created) => {
        this.password = '';
        this.confirmPassword = '';
        this.busy.set(false);
        this.keyCreated.emit(created);
      },
      error: (err) => {
        this.busy.set(false);
        this.error.set(err.error?.detail ?? 'Failed to generate key pair.');
      },
    });
  }
}
