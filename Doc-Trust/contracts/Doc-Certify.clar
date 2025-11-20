;; SecureDocChain - Digital Document Notarization System
;; A comprehensive blockchain-based notarization platform that provides
;; cryptographic proof of document existence, integrity verification,
;; and timestamped authentication through authorized digital notaries

;; ERROR CONSTANTS
(define-constant ERROR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERROR-DOCUMENT-ALREADY-EXISTS (err u101))
(define-constant ERROR-DOCUMENT-NOT-FOUND (err u102))
(define-constant ERROR-INVALID-DOCUMENT-HASH (err u103))
(define-constant ERROR-DOCUMENT-ALREADY-NOTARIZED (err u104))
(define-constant ERROR-INVALID-DIGITAL-SIGNATURE (err u105))
(define-constant ERROR-NOTARY-NOT-AUTHORIZED (err u106))
(define-constant ERROR-CONTRACT-IS-PAUSED (err u107))
(define-constant ERROR-DOCUMENT-IS-REVOKED (err u108))

;; VALIDATION CONSTANTS

(define-constant VALID-DOCUMENT-HASH-LENGTH u32)
(define-constant MAXIMUM-METADATA-CHARACTER-LENGTH u256)
(define-constant MAXIMUM-BATCH-VERIFICATION-SIZE u10)

;; ADMINISTRATIVE CONSTANTS
(define-constant contract-owner-address tx-sender)

;; DATA STRUCTURES - DOCUMENT REGISTRY
;; Core notarized document registry mapping
(define-map notarized-documents-registry
  { document-hash: (buff 32) }
  {
    document-owner-address: principal,
    certifying-notary-address: principal,
    notarization-block-timestamp: uint,
    notarization-blockchain-height: uint,
    document-cryptographic-signature: (optional (buff 65)),
    document-supplementary-metadata: (string-utf8 256),
    document-revocation-status: bool,
    document-last-updated-timestamp: uint
  }
)

;; Certified notary authority registry mapping
(define-map authorized-notaries-registry
  { notary-address: principal }
  { 
    notary-authorization-status: bool,
    notary-certification-timestamp: uint,
    notary-authorizing-principal: principal,
    notary-total-documents-count: uint
  }
)

;; User document ownership tracking mapping
(define-map user-document-ownership-registry
  { owner-address: principal, document-hash: (buff 32) }
  { 
    ownership-verification-confirmed: bool,
    ownership-registration-timestamp: uint
  }
)

;; STATE VARIABLES
(define-data-var global-total-notarized-documents-count uint u0)
(define-data-var global-total-certified-notaries-count uint u0)
(define-data-var contract-system-operational-status bool true)
(define-data-var contract-current-version-string (string-ascii 10) "v1.0.0")

;; PRIVATE VALIDATION HELPER FUNCTIONS
(define-private (is-valid-document-hash-format (input-document-hash (buff 32)))
  (is-eq (len input-document-hash) VALID-DOCUMENT-HASH-LENGTH)
)

(define-private (is-notary-currently-authorized (checked-notary-address principal))
  (match (map-get? authorized-notaries-registry { notary-address: checked-notary-address })
    notary-registry-record (get notary-authorization-status notary-registry-record)
    false
  )
)

(define-private (does-document-already-exist (checked-document-hash (buff 32)))
  (is-some (map-get? notarized-documents-registry { document-hash: checked-document-hash }))
)

(define-private (is-contract-system-currently-operational)
  (var-get contract-system-operational-status)
)

(define-private (is-caller-authorized-principal (required-authorized-principal principal))
  (is-eq tx-sender required-authorized-principal)
)

(define-private (is-principal-not-contract-owner (checked-principal-address principal))
  (not (is-eq checked-principal-address contract-owner-address))
)

(define-private (is-metadata-length-valid (input-metadata-string (string-utf8 256)))
  (<= (len input-metadata-string) MAXIMUM-METADATA-CHARACTER-LENGTH)
)

(define-private (is-digital-signature-format-valid (input-signature-data (optional (buff 65))))
  (match input-signature-data
    signature-buffer (and (>= (len signature-buffer) u64) (<= (len signature-buffer) u65))
    true
  )
)

(define-private (is-version-string-format-valid (input-version-string (string-ascii 10)))
  (and (> (len input-version-string) u0) (<= (len input-version-string) u10))
)

;; PUBLIC FUNCTIONS - NOTARY MANAGEMENT
(define-public (register-new-certified-notary (new-notary-principal-address principal))
  (begin
    (asserts! (is-contract-system-currently-operational) ERROR-CONTRACT-IS-PAUSED)
    (asserts! (is-caller-authorized-principal contract-owner-address) ERROR-UNAUTHORIZED-ACCESS)
    (asserts! (is-principal-not-contract-owner new-notary-principal-address) ERROR-UNAUTHORIZED-ACCESS)
    (asserts! (not (is-notary-currently-authorized new-notary-principal-address)) ERROR-DOCUMENT-ALREADY-EXISTS)
    
    (map-set authorized-notaries-registry
      { notary-address: new-notary-principal-address }
      {
        notary-authorization-status: true,
        notary-certification-timestamp: stacks-block-height,
        notary-authorizing-principal: tx-sender,
        notary-total-documents-count: u0
      }
    )
    (var-set global-total-certified-notaries-count (+ (var-get global-total-certified-notaries-count) u1))
    (ok new-notary-principal-address)
  )
)

(define-public (revoke-existing-notary-certification (target-notary-principal-address principal))
  (begin
    (asserts! (is-contract-system-currently-operational) ERROR-CONTRACT-IS-PAUSED)
    (asserts! (is-caller-authorized-principal contract-owner-address) ERROR-UNAUTHORIZED-ACCESS)
    (asserts! (is-notary-currently-authorized target-notary-principal-address) ERROR-DOCUMENT-NOT-FOUND)
    
    (match (map-get? authorized-notaries-registry { notary-address: target-notary-principal-address })
      existing-notary-registry-record 
      (begin
        (map-set authorized-notaries-registry
          { notary-address: target-notary-principal-address }
          (merge existing-notary-registry-record { notary-authorization-status: false })
        )
        (ok target-notary-principal-address)
      )
      ERROR-DOCUMENT-NOT-FOUND
    )
  )
)

;; PUBLIC FUNCTIONS - DOCUMENT NOTARIZATION
(define-public (notarize-new-document 
  (submitted-document-hash (buff 32))
  (document-owner-principal-address principal)
  (document-supplementary-metadata-string (string-utf8 256))
  (document-digital-signature-data (optional (buff 65))))
  (let
    (
      (current-block-timestamp stacks-block-height)
    )
    (begin
      ;; System and authorization validations
      (asserts! (is-contract-system-currently-operational) ERROR-CONTRACT-IS-PAUSED)
      (asserts! (is-valid-document-hash-format submitted-document-hash) ERROR-INVALID-DOCUMENT-HASH)
      (asserts! (is-notary-currently-authorized tx-sender) ERROR-NOTARY-NOT-AUTHORIZED)
      (asserts! (not (does-document-already-exist submitted-document-hash)) ERROR-DOCUMENT-ALREADY-EXISTS)
      
      ;; Input validation
      (asserts! (is-metadata-length-valid document-supplementary-metadata-string) ERROR-INVALID-DOCUMENT-HASH)
      (asserts! (is-digital-signature-format-valid document-digital-signature-data) ERROR-INVALID-DIGITAL-SIGNATURE)
      (asserts! (not (is-eq document-owner-principal-address contract-owner-address)) ERROR-UNAUTHORIZED-ACCESS)
      
      ;; Register notarized document in registry
      (map-set notarized-documents-registry
        { document-hash: submitted-document-hash }
        {
          document-owner-address: document-owner-principal-address,
          certifying-notary-address: tx-sender,
          notarization-block-timestamp: current-block-timestamp,
          notarization-blockchain-height: current-block-timestamp,
          document-cryptographic-signature: document-digital-signature-data,
          document-supplementary-metadata: document-supplementary-metadata-string,
          document-revocation-status: false,
          document-last-updated-timestamp: current-block-timestamp
        }
      )
      
      ;; Update user ownership index
      (map-set user-document-ownership-registry
        { owner-address: document-owner-principal-address, document-hash: submitted-document-hash }
        { 
          ownership-verification-confirmed: true,
          ownership-registration-timestamp: current-block-timestamp
        }
      )
      
      ;; Update notary statistics counter
      (match (map-get? authorized-notaries-registry { notary-address: tx-sender })
        notary-registry-record
        (map-set authorized-notaries-registry
          { notary-address: tx-sender }
          (merge notary-registry-record { 
            notary-total-documents-count: (+ (get notary-total-documents-count notary-registry-record) u1)
          })
        )
        false
      )
      
      ;; Update global document counter
      (var-set global-total-notarized-documents-count (+ (var-get global-total-notarized-documents-count) u1))
      (ok submitted-document-hash)
    )
  )
)

(define-public (revoke-notarized-document-certification (target-document-hash (buff 32)))
  (let
    (
      (document-registry-record (unwrap! (map-get? notarized-documents-registry { document-hash: target-document-hash }) ERROR-DOCUMENT-NOT-FOUND))
      (current-block-timestamp stacks-block-height)
    )
    (begin
      (asserts! (is-contract-system-currently-operational) ERROR-CONTRACT-IS-PAUSED)
      (asserts! (is-valid-document-hash-format target-document-hash) ERROR-INVALID-DOCUMENT-HASH)
      (asserts! (or 
        (is-caller-authorized-principal (get document-owner-address document-registry-record))
        (is-caller-authorized-principal (get certifying-notary-address document-registry-record))
        (is-caller-authorized-principal contract-owner-address)
      ) ERROR-UNAUTHORIZED-ACCESS)
      
      (map-set notarized-documents-registry
        { document-hash: target-document-hash }
        (merge document-registry-record { 
          document-revocation-status: true,
          document-last-updated-timestamp: current-block-timestamp
        })
      )
      (ok target-document-hash)
    )
  )
)

(define-public (update-document-metadata 
  (target-document-hash (buff 32)) 
  (updated-metadata-string (string-utf8 256)))
  (let
    (
      (document-registry-record (unwrap! (map-get? notarized-documents-registry { document-hash: target-document-hash }) ERROR-DOCUMENT-NOT-FOUND))
      (current-block-timestamp stacks-block-height)
    )
    (begin
      (asserts! (is-contract-system-currently-operational) ERROR-CONTRACT-IS-PAUSED)
      (asserts! (is-valid-document-hash-format target-document-hash) ERROR-INVALID-DOCUMENT-HASH)
      (asserts! (is-caller-authorized-principal (get document-owner-address document-registry-record)) ERROR-UNAUTHORIZED-ACCESS)
      (asserts! (not (get document-revocation-status document-registry-record)) ERROR-DOCUMENT-IS-REVOKED)
      
      (map-set notarized-documents-registry
        { document-hash: target-document-hash }
        (merge document-registry-record { 
          document-supplementary-metadata: updated-metadata-string,
          document-last-updated-timestamp: current-block-timestamp
        })
      )
      (ok target-document-hash)
    )
  )
)

;; PUBLIC FUNCTIONS - DOCUMENT VERIFICATION
(define-public (verify-single-document-authenticity (queried-document-hash (buff 32)))
  (begin
    (asserts! (is-valid-document-hash-format queried-document-hash) ERROR-INVALID-DOCUMENT-HASH)
    (match (map-get? notarized-documents-registry { document-hash: queried-document-hash })
      document-registry-record (ok document-registry-record)
      ERROR-DOCUMENT-NOT-FOUND
    )
  )
)

(define-public (verify-multiple-documents-authenticity (document-hash-list (list 10 (buff 32))))
  (ok (map get-document-registry-record document-hash-list))
)

;; READ-ONLY QUERY FUNCTIONS
(define-read-only (get-document-registry-record (queried-document-hash (buff 32)))
  (map-get? notarized-documents-registry { document-hash: queried-document-hash })
)

(define-read-only (verify-user-document-ownership (user-principal-address principal) (queried-document-hash (buff 32)))
  (match (map-get? notarized-documents-registry { document-hash: queried-document-hash })
    document-registry-record (is-eq user-principal-address (get document-owner-address document-registry-record))
    false
  )
)

(define-read-only (get-notary-current-authorization-status (queried-notary-address principal))
  (is-notary-currently-authorized queried-notary-address)
)

(define-read-only (get-notary-complete-profile (queried-notary-address principal))
  (map-get? authorized-notaries-registry { notary-address: queried-notary-address })
)

(define-read-only (get-global-notarized-documents-total-count)
  (var-get global-total-notarized-documents-count)
)

(define-read-only (get-global-certified-notaries-total-count)
  (var-get global-total-certified-notaries-count)
)

(define-read-only (verify-document-current-validity-status (queried-document-hash (buff 32)))
  (match (map-get? notarized-documents-registry { document-hash: queried-document-hash })
    document-registry-record (not (get document-revocation-status document-registry-record))
    false
  )
)

(define-read-only (get-contract-owner-principal-address)
  contract-owner-address
)

(define-read-only (get-document-notarization-timestamp (queried-document-hash (buff 32)))
  (match (map-get? notarized-documents-registry { document-hash: queried-document-hash })
    document-registry-record (some (get notarization-block-timestamp document-registry-record))
    none
  )
)

(define-read-only (get-contract-current-version-string)
  (var-get contract-current-version-string)
)

(define-read-only (get-contract-system-operational-status)
  (is-contract-system-currently-operational)
)

;; PUBLIC FUNCTIONS - ADMINISTRATIVE SYSTEM CONTROLS
(define-public (pause-contract-system-operations)
  (begin
    (asserts! (is-caller-authorized-principal contract-owner-address) ERROR-UNAUTHORIZED-ACCESS)
    (var-set contract-system-operational-status false)
    (ok true)
  )
)

(define-public (resume-contract-system-operations)
  (begin
    (asserts! (is-caller-authorized-principal contract-owner-address) ERROR-UNAUTHORIZED-ACCESS)
    (var-set contract-system-operational-status true)
    (ok true)
  )
)

(define-public (update-contract-version-string (new-version-string-value (string-ascii 10)))
  (begin
    (asserts! (is-caller-authorized-principal contract-owner-address) ERROR-UNAUTHORIZED-ACCESS)
    (asserts! (is-version-string-format-valid new-version-string-value) ERROR-INVALID-DOCUMENT-HASH)
    (var-set contract-current-version-string new-version-string-value)
    (ok new-version-string-value)
  )
)

;; END OF CONTRACT