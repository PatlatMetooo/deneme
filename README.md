# Proxy 

**© 2026-2027 TM C Patlat - Kuzgun Community**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python)
![Status](https://img.shields.io/badge/Status-Active-success?style=for-the-badge)
![License](https://img.shields.io/badge/Community-Kuzgun-black?style=for-the-badge)

---

## 📑 İçindekiler (Table of Contents)

- [🇹🇷 Türkçe](#-türkçe)
  - [Proje Hakkında](#proje-hakkında)
  - [Özellikler](#özellikler)
  - [Gereksinimler ve Klasör Yapısı](#gereksinimler-ve-klasör-yapısı)
  - [Kurulum (Adım Adım)](#kurulum-adım-adım)
  - [Detaylı Kullanım](#detaylı-kullanım)
  - [Sık Karşılaşılan Hatalar ve Çözümleri](#sık-karşılaşılan-hatalar-ve-çözümleri)
- [🇬🇧 English](#-english)
  - [About the Project](#about-the-project)
  - [Features](#features)
  - [Requirements & Directory Structure](#requirements--directory-structure)
  - [Installation (Step-by-Step)](#installation-step-by-step)
  - [Detailed Usage](#detailed-usage)
  - [Troubleshooting](#troubleshooting)

---

## 🇹🇷 Türkçe

### Proje Hakkında
**Proxy Test**, elinizdeki proxy listelerini hızlı, güvenilir ve izole bir şekilde test etmenizi sağlayan Python tabanlı bir araçtır. Proje, sisteminizdeki diğer Python paketleriyle çakışmaması için kendi sanal ortamı (`.venv`) ile birlikte yapılandırılmıştır.

### Özellikler
- **İzole Çalışma Ortamı:** Hazır `.venv` yapısı sayesinde ek kurulum karmaşası olmadan doğrudan çalışır.
- **Bağımsız SSL/TLS Doğrulama:** `certifi` kütüphanesi ile güvenli HTTPS bağlantı testleri yapar.
- **Karakter Kodlama Desteği:** `charset_normalizer` ile sunucu yanıtlarını hatasız işler.
- **Çoklu Platform Uyumu:** Windows, Linux ve macOS sistemlerinde sorunsuz çalıştırılabilir.

### Gereksinimler ve Klasör Yapısı
- **Python:** 3.8 veya üzeri
- **Klasör Yapısı:**
  ```text
  proxy
  ├── .venv/               # İzole Python sanal ortamı ve kurulu paketler
  ├── main.py              # Ana çalıştırma betiği (arşivdeki gerçek adına göre değişebilir)
  ├── proxies.txt          # (Opsiyonel) Test edilecek proxy listesi
  └── README.md            # Proje dokümantasyonu
