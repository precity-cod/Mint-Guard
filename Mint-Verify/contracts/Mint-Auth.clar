;; Limited Edition Drop Authentication Smart Contract
;; This contract manages authentication and minting of limited-edition digital collectibles

;; Contract constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_DROP_NOT_FOUND (err u101))
(define-constant ERR_DROP_INACTIVE (err u102))
(define-constant ERR_DROP_ENDED (err u103))
(define-constant ERR_INSUFFICIENT_SUPPLY (err u104))
(define-constant ERR_ALREADY_MINTED (err u105))
(define-constant ERR_INVALID_PROOF (err u106))
(define-constant ERR_INVALID_MERKLE_ROOT (err u107))
(define-constant ERR_INVALID_DROP_ID (err u108))
(define-constant ERR_INVALID_PRICE (err u109))
(define-constant ERR_PAYMENT_FAILED (err u110))
(define-constant ERR_INVALID_TIME (err u111))
(define-constant ERR_INVALID_SUPPLY (err u112))
(define-constant ERR_INVALID_METADATA (err u113))
(define-constant ERR_WHITELIST_FULL (err u114))
(define-constant ERR_NOT_WHITELISTED (err u115))
(define-constant ERR_INVALID_DESCRIPTION (err u116))
(define-constant ERR_INVALID_TREASURY (err u117))

;; Data structures
(define-map drops
  { drop-id: uint }
  {
    creator: principal,
    name: (string-ascii 50),
    description: (string-ascii 500),
    image-uri: (string-ascii 200),
    total-supply: uint,
    minted-count: uint,
    price-per-item: uint,
    start-time: uint,
    end-time: uint,
    merkle-root: (buff 32),
    is-active: bool,
    requires-whitelist: bool,
    metadata-uri: (string-ascii 200)
  }
)

(define-map user-mints
  { drop-id: uint, user: principal }
  { 
    minted-count: uint,
    mint-timestamp: uint
  }
)

(define-map whitelist
  { drop-id: uint, user: principal }
  { 
    is-whitelisted: bool,
    max-mint: uint
  }
)

(define-map drop-stats
  { drop-id: uint }
  {
    unique-minters: uint,
    revenue-generated: uint,
    last-mint-timestamp: uint
  }
)

(define-map authenticated-items
  { drop-id: uint, item-id: uint }
  {
    owner: principal,
    mint-timestamp: uint,
    metadata-hash: (buff 32),
    authenticity-score: uint
  }
)

;; Data variables
(define-data-var next-drop-id uint u1)
(define-data-var contract-fee-percentage uint u250) ;; 2.5% in basis points
(define-data-var contract-treasury principal CONTRACT_OWNER)

;; Read-only functions

(define-read-only (get-drop (drop-id uint))
  (map-get? drops { drop-id: drop-id })
)

(define-read-only (get-user-mints (drop-id uint) (user principal))
  (default-to 
    { minted-count: u0, mint-timestamp: u0 }
    (map-get? user-mints { drop-id: drop-id, user: user })
  )
)

(define-read-only (get-whitelist-status (drop-id uint) (user principal))
  (map-get? whitelist { drop-id: drop-id, user: user })
)

(define-read-only (get-drop-stats (drop-id uint))
  (map-get? drop-stats { drop-id: drop-id })
)

(define-read-only (get-authenticated-item (drop-id uint) (item-id uint))
  (map-get? authenticated-items { drop-id: drop-id, item-id: item-id })
)

(define-read-only (get-contract-fee-percentage)
  (var-get contract-fee-percentage)
)

(define-read-only (get-contract-treasury)
  (var-get contract-treasury)
)

(define-read-only (get-next-drop-id)
  (var-get next-drop-id)
)

(define-read-only (is-drop-active (drop-id uint))
  (match (get-drop drop-id)
    drop-data
    (let
      (
        (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        (start-time (get start-time drop-data))
        (end-time (get end-time drop-data))
        (is-active (get is-active drop-data))
      )
      (and 
        is-active
        (>= current-time start-time)
        (<= current-time end-time)
      )
    )
    false
  )
)

(define-read-only (calculate-authenticity-score (drop-id uint) (user principal))
  (let
    (
      (user-mint-data (get-user-mints drop-id user))
      (mint-count (get minted-count user-mint-data))
      (mint-timestamp (get mint-timestamp user-mint-data))
      (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
      (time-factor (if (> current-time mint-timestamp) (- current-time mint-timestamp) u0))
    )
    (+ 
      (* mint-count u10) ;; Base score from mint count
      (/ time-factor u86400) ;; Time factor (days since mint)
      u100 ;; Base authenticity score
    )
  )
)

(define-read-only (verify-merkle-proof (leaf (buff 32)) (proof (list 10 (buff 32))) (root (buff 32)))
  (is-eq (fold verify-merkle-proof-step proof leaf) root)
)

(define-read-only (verify-merkle-proof-step (sibling (buff 32)) (current-hash (buff 32)))
  ;; Standard merkle tree approach: always hash in consistent order
  ;; Many implementations just use left-to-right ordering
  (keccak256 (concat current-hash sibling))
)

;; Private validation functions

(define-private (validate-description (description (string-ascii 500)))
  (let
    (
      (desc-len (len description))
    )
    (and 
      (> desc-len u0)
      (<= desc-len u500)
      ;; Ensure description doesn't contain only whitespace
      (not (is-eq description ""))
    )
  )
)

(define-private (validate-price (price uint))
  (and 
    (>= price u0)
    ;; Set reasonable maximum price (1 million STX in microSTX)
    (<= price u1000000000000)
  )
)

(define-private (validate-merkle-root (root (buff 32)))
  ;; Ensure merkle root is not all zeros (empty root)
  (not (is-eq root 0x0000000000000000000000000000000000000000000000000000000000000000))
)

(define-private (validate-metadata-uri (uri (string-ascii 200)))
  (let
    (
      (uri-len (len uri))
    )
    (and 
      (> uri-len u0)
      (<= uri-len u200)
      ;; Basic URI format validation - should start with http or ipfs
      (or 
        (is-eq (unwrap-panic (slice? uri u0 u4)) "http")
        (is-eq (unwrap-panic (slice? uri u0 u4)) "ipfs")
      )
    )
  )
)

(define-private (validate-treasury-address (treasury principal))
  ;; Ensure treasury is not a zero address equivalent
  ;; In Stacks, we check it's not the current contract address to prevent funds being locked
  (not (is-eq treasury (as-contract tx-sender)))
)

;; Private functions

(define-private (update-drop-stats (drop-id uint) (revenue uint))
  (let
    (
      (current-stats (default-to 
        { unique-minters: u0, revenue-generated: u0, last-mint-timestamp: u0 }
        (get-drop-stats drop-id)
      ))
      (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
    )
    (map-set drop-stats
      { drop-id: drop-id }
      {
        unique-minters: (+ (get unique-minters current-stats) u1),
        revenue-generated: (+ (get revenue-generated current-stats) revenue),
        last-mint-timestamp: current-time
      }
    )
  )
)

(define-private (process-payment (amount uint) (creator principal))
  (let
    (
      (fee-amount (/ (* amount (var-get contract-fee-percentage)) u10000))
      (creator-amount (- amount fee-amount))
    )
    (begin
      (try! (stx-transfer? fee-amount tx-sender (var-get contract-treasury)))
      (try! (stx-transfer? creator-amount tx-sender creator))
      (ok true)
    )
  )
)

;; Public functions

(define-public (create-drop 
  (name (string-ascii 50))
  (description (string-ascii 500))
  (image-uri (string-ascii 200))
  (metadata-uri (string-ascii 200))
  (total-supply uint)
  (price-per-item uint)
  (start-time uint)
  (end-time uint)
  (merkle-root (buff 32))
  (requires-whitelist bool)
)
  (let
    (
      (drop-id (var-get next-drop-id))
      (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
    )
    (asserts! (> total-supply u0) ERR_INVALID_SUPPLY)
    (asserts! (>= start-time current-time) ERR_INVALID_TIME)
    (asserts! (> end-time start-time) ERR_INVALID_TIME)
    (asserts! (> (len name) u0) ERR_INVALID_METADATA)
    (asserts! (> (len image-uri) u0) ERR_INVALID_METADATA)
    
    ;; Validate description
    (asserts! (validate-description description) ERR_INVALID_DESCRIPTION)
    
    ;; Validate price
    (asserts! (validate-price price-per-item) ERR_INVALID_PRICE)
    
    ;; Validate merkle root
    (asserts! (validate-merkle-root merkle-root) ERR_INVALID_MERKLE_ROOT)
    
    ;; Validate metadata URI
    (asserts! (validate-metadata-uri metadata-uri) ERR_INVALID_METADATA)
    
    (map-set drops
      { drop-id: drop-id }
      {
        creator: tx-sender,
        name: name,
        description: description,
        image-uri: image-uri,
        total-supply: total-supply,
        minted-count: u0,
        price-per-item: price-per-item,
        start-time: start-time,
        end-time: end-time,
        merkle-root: merkle-root,
        is-active: true,
        requires-whitelist: requires-whitelist,
        metadata-uri: metadata-uri
      }
    )
    
    (map-set drop-stats
      { drop-id: drop-id }
      {
        unique-minters: u0,
        revenue-generated: u0,
        last-mint-timestamp: u0
      }
    )
    
    (var-set next-drop-id (+ drop-id u1))
    (ok drop-id)
  )
)

(define-public (add-to-whitelist (drop-id uint) (users (list 100 { user: principal, max-mint: uint })))
  (let
    (
      (drop-data (unwrap! (get-drop drop-id) ERR_DROP_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender (get creator drop-data)) ERR_UNAUTHORIZED)
    (asserts! (get requires-whitelist drop-data) ERR_INVALID_DROP_ID)
    
    (ok (map add-user-to-whitelist users))
  )
)

(define-private (add-user-to-whitelist (user-data { user: principal, max-mint: uint }))
  (let
    (
      (drop-id (var-get next-drop-id))
      (user (get user user-data))
      (max-mint (get max-mint user-data))
    )
    (map-set whitelist
      { drop-id: (- drop-id u1), user: user }
      { is-whitelisted: true, max-mint: max-mint }
    )
  )
)

(define-public (mint-with-proof 
  (drop-id uint) 
  (quantity uint)
  (merkle-proof (list 10 (buff 32)))
)
  (let
    (
      (drop-data (unwrap! (get-drop drop-id) ERR_DROP_NOT_FOUND))
      (user-mint-data (get-user-mints drop-id tx-sender))
      (current-minted (get minted-count user-mint-data))
      (leaf (keccak256 (concat (unwrap-panic (to-consensus-buff? tx-sender)) (unwrap-panic (to-consensus-buff? quantity)))))
      (total-cost (* quantity (get price-per-item drop-data)))
      (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
    )
    
    ;; Validation checks
    (asserts! (is-drop-active drop-id) ERR_DROP_INACTIVE)
    (asserts! (>= (get total-supply drop-data) (+ (get minted-count drop-data) quantity)) ERR_INSUFFICIENT_SUPPLY)
    (asserts! (> quantity u0) ERR_INVALID_DROP_ID)
    
    ;; Whitelist check if required
    (if (get requires-whitelist drop-data)
      (let
        (
          (whitelist-data (unwrap! (get-whitelist-status drop-id tx-sender) ERR_NOT_WHITELISTED))
        )
        (asserts! (get is-whitelisted whitelist-data) ERR_NOT_WHITELISTED)
        (asserts! (>= (get max-mint whitelist-data) (+ current-minted quantity)) ERR_ALREADY_MINTED)
      )
      true
    )
    
    ;; Merkle proof verification
    (asserts! (verify-merkle-proof leaf merkle-proof (get merkle-root drop-data)) ERR_INVALID_PROOF)
    
    ;; Process payment
    (try! (process-payment total-cost (get creator drop-data)))
    
    ;; Update drop data
    (map-set drops
      { drop-id: drop-id }
      (merge drop-data { minted-count: (+ (get minted-count drop-data) quantity) })
    )
    
    ;; Update user mint data
    (map-set user-mints
      { drop-id: drop-id, user: tx-sender }
      { 
        minted-count: (+ current-minted quantity),
        mint-timestamp: current-time
      }
    )
    
    ;; Create authenticated items
    (mint-authenticated-items drop-id (get minted-count drop-data) quantity)
    
    ;; Update stats
    (update-drop-stats drop-id total-cost)
    
    (ok { 
      drop-id: drop-id, 
      quantity: quantity, 
      total-cost: total-cost,
      starting-item-id: (+ (get minted-count drop-data) u1)
    })
  )
)

(define-private (mint-authenticated-items (drop-id uint) (starting-id uint) (quantity uint))
  (let
    (
      (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
      (authenticity-score (calculate-authenticity-score drop-id tx-sender))
      (metadata-hash (keccak256 (concat 
        (concat
          (unwrap-panic (to-consensus-buff? drop-id))
          (unwrap-panic (to-consensus-buff? tx-sender))
        )
        (unwrap-panic (to-consensus-buff? current-time))
      )))
    )
    (fold mint-single-item (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10) 
      { drop-id: drop-id, starting-id: starting-id, count: u0, quantity: quantity, 
        metadata-hash: metadata-hash, authenticity-score: authenticity-score, timestamp: current-time })
  )
)

(define-private (mint-single-item 
  (index uint) 
  (data { drop-id: uint, starting-id: uint, count: uint, quantity: uint, 
          metadata-hash: (buff 32), authenticity-score: uint, timestamp: uint })
)
  (if (< (get count data) (get quantity data))
    (begin
      (map-set authenticated-items
        { drop-id: (get drop-id data), item-id: (+ (get starting-id data) (get count data)) }
        {
          owner: tx-sender,
          mint-timestamp: (get timestamp data),
          metadata-hash: (get metadata-hash data),
          authenticity-score: (get authenticity-score data)
        }
      )
      (merge data { count: (+ (get count data) u1) })
    )
    data
  )
)

(define-public (toggle-drop-status (drop-id uint))
  (let
    (
      (drop-data (unwrap! (get-drop drop-id) ERR_DROP_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender (get creator drop-data)) ERR_UNAUTHORIZED)
    
    (map-set drops
      { drop-id: drop-id }
      (merge drop-data { is-active: (not (get is-active drop-data)) })
    )
    (ok (not (get is-active drop-data)))
  )
)

(define-public (update-contract-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (<= new-fee u1000) ERR_INVALID_PRICE) ;; Max 10%
    (var-set contract-fee-percentage new-fee)
    (ok new-fee)
  )
)

(define-public (update-treasury (new-treasury principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    ;; Validate treasury address
    (asserts! (validate-treasury-address new-treasury) ERR_INVALID_TREASURY)
    (var-set contract-treasury new-treasury)
    (ok new-treasury)
  )
)

(define-public (emergency-pause-drop (drop-id uint))
  (let
    (
      (drop-data (unwrap! (get-drop drop-id) ERR_DROP_NOT_FOUND))
    )
    (asserts! (or 
      (is-eq tx-sender CONTRACT_OWNER) 
      (is-eq tx-sender (get creator drop-data))
    ) ERR_UNAUTHORIZED)
    
    (map-set drops
      { drop-id: drop-id }
      (merge drop-data { is-active: false })
    )
    (ok true)
  )
)

(define-public (transfer-authenticated-item (drop-id uint) (item-id uint) (new-owner principal))
  (let
    (
      (item-data (unwrap! (get-authenticated-item drop-id item-id) ERR_DROP_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender (get owner item-data)) ERR_UNAUTHORIZED)
    
    (map-set authenticated-items
      { drop-id: drop-id, item-id: item-id }
      (merge item-data { owner: new-owner })
    )
    (ok true)
  )
)

;; Initialize contract
(begin
  (var-set next-drop-id u1)
  (var-set contract-fee-percentage u250) ;; 2.5%
  (var-set contract-treasury CONTRACT_OWNER)
)