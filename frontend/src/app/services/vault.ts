import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

export interface VaultKey {
  id: string;
  algorithm: string;
}

export interface VaultFile {
  id: string;
  original_name: string;
  algorithm: string;
  key_id: string;
}

@Injectable({
  providedIn: 'root',
})
export class Vault {
  private readonly http = inject(HttpClient);
  private readonly apiUrl = 'http://127.0.0.1:8000';

  listKeys(): Observable<VaultKey[]> {
    return this.http.get<VaultKey[]>(`${this.apiUrl}/keys`);
  }

  createKey(password: string): Observable<VaultKey> {
    return this.http.post<VaultKey>(`${this.apiUrl}/keys`, { password });
  }

  listFiles(): Observable<VaultFile[]> {
    return this.http.get<VaultFile[]>(`${this.apiUrl}/files`);
  }

  uploadFile(keyId: string, file: File): Observable<{ id: string; original_name: string }> {
    const formData = new FormData();
    formData.append('key_id', keyId);
    formData.append('file', file);
    return this.http.post<{ id: string; original_name: string }>(`${this.apiUrl}/files`, formData);
  }

  decryptFile(fileId: string, password: string): Observable<Blob> {
    return this.http.post(
      `${this.apiUrl}/files/${fileId}/decrypt`,
      { password },
      { responseType: 'blob' },
    );
  }

  deleteFile(fileId: string): Observable<void> {
    return this.http.delete<void>(`${this.apiUrl}/files/${fileId}`);
  }
}
