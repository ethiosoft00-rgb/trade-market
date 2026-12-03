-- ==========================================
-- TRADE MARKET DATABASE
-- PostgreSQL / Supabase
-- ==========================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ==========================================
-- 1. USERS
-- ==========================================

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    phone VARCHAR(20) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,

    full_name VARCHAR(150),

    referral_code VARCHAR(20) UNIQUE NOT NULL,
    referred_by UUID REFERENCES users(id),

    role VARCHAR(20) NOT NULL DEFAULT 'user'
        CHECK (role IN ('user', 'admin')),

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'blocked')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 2. WALLETS
-- ==========================================

CREATE TABLE IF NOT EXISTS wallets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID UNIQUE NOT NULL REFERENCES users(id)
        ON DELETE CASCADE,

    currency VARCHAR(10) NOT NULL DEFAULT 'ETB',

    balance NUMERIC(18,2) NOT NULL DEFAULT 0
        CHECK (balance >= 0),

    locked_balance NUMERIC(18,2) NOT NULL DEFAULT 0
        CHECK (locked_balance >= 0),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 3. PRODUCTS
-- ==========================================

CREATE TABLE IF NOT EXISTS products (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    name VARCHAR(150) NOT NULL,

    description TEXT,

    image_url TEXT,

    price NUMERIC(18,2) NOT NULL
        CHECK (price >= 0),

    stock INTEGER NOT NULL DEFAULT 0
        CHECK (stock >= 0),

    category VARCHAR(100),

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'inactive')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 4. PACKAGES
-- DAILY / WEEKLY / MONTHLY / YEARLY
-- ==========================================

CREATE TABLE IF NOT EXISTS packages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    name VARCHAR(50) UNIQUE NOT NULL,

    duration_days INTEGER NOT NULL
        CHECK (duration_days > 0),

    price NUMERIC(18,2) NOT NULL
        CHECK (price >= 0),

    withdrawal_lock_days INTEGER NOT NULL DEFAULT 0
        CHECK (withdrawal_lock_days >= 0),

    description TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'inactive')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 5. USER PACKAGE PURCHASES
-- ==========================================

CREATE TABLE IF NOT EXISTS user_packages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL REFERENCES users(id),

    package_id UUID NOT NULL REFERENCES packages(id),

    purchase_price NUMERIC(18,2) NOT NULL
        CHECK (purchase_price >= 0),

    purchased_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    expires_at TIMESTAMPTZ NOT NULL,

    withdrawal_available_at TIMESTAMPTZ NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (
            status IN (
                'active',
                'completed',
                'cancelled'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 6. DEPOSIT REQUESTS
-- Minimum deposit = 1,000 ETB
-- ==========================================

CREATE TABLE IF NOT EXISTS deposits (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL REFERENCES users(id),

    amount NUMERIC(18,2) NOT NULL
        CHECK (amount >= 1000),

    payment_method VARCHAR(50),

    transaction_reference VARCHAR(150),

    receipt_url TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'approved',
                'rejected'
            )
        ),

    reviewed_by UUID REFERENCES users(id),

    admin_note TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    reviewed_at TIMESTAMPTZ
);


-- ==========================================
-- 7. WITHDRAWAL REQUESTS
-- Minimum withdrawal = 200 ETB
-- ==========================================

CREATE TABLE IF NOT EXISTS withdrawals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL REFERENCES users(id),

    amount NUMERIC(18,2) NOT NULL
        CHECK (amount >= 200),

    payment_method VARCHAR(50) NOT NULL,

    account_name VARCHAR(150),

    account_number VARCHAR(150) NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'approved',
                'rejected',
                'completed'
            )
        ),

    reviewed_by UUID REFERENCES users(id),

    admin_note TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    reviewed_at TIMESTAMPTZ
);


-- ==========================================
-- 8. TRANSACTION HISTORY
-- ==========================================

CREATE TABLE IF NOT EXISTS transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL REFERENCES users(id),

    type VARCHAR(30) NOT NULL
        CHECK (
            type IN (
                'deposit',
                'withdrawal',
                'package_purchase',
                'product_purchase',
                'p2p_buy',
                'p2p_sell',
                'refund',
                'transfer'
            )
        ),

    amount NUMERIC(18,2) NOT NULL,

    direction VARCHAR(10) NOT NULL
        CHECK (
            direction IN (
                'credit',
                'debit'
            )
        ),

    reference_id UUID,

    description TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'completed'
        CHECK (
            status IN (
                'pending',
                'completed',
                'failed',
                'cancelled'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 9. P2P MARKETPLACE LISTINGS
-- ==========================================

CREATE TABLE IF NOT EXISTS p2p_listings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    seller_id UUID NOT NULL REFERENCES users(id),

    title VARCHAR(150) NOT NULL,

    description TEXT,

    price NUMERIC(18,2) NOT NULL
        CHECK (price > 0),

    quantity NUMERIC(18,2) NOT NULL
        CHECK (quantity > 0),

    remaining_quantity NUMERIC(18,2) NOT NULL
        CHECK (remaining_quantity >= 0),

    payment_method VARCHAR(100),

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (
            status IN (
                'active',
                'completed',
                'cancelled'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 10. P2P ORDERS
-- ==========================================

CREATE TABLE IF NOT EXISTS p2p_orders (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    listing_id UUID NOT NULL REFERENCES p2p_listings(id),

    buyer_id UUID NOT NULL REFERENCES users(id),

    seller_id UUID NOT NULL REFERENCES users(id),

    quantity NUMERIC(18,2) NOT NULL
        CHECK (quantity > 0),

    unit_price NUMERIC(18,2) NOT NULL
        CHECK (unit_price > 0),

    total_amount NUMERIC(18,2) NOT NULL
        CHECK (total_amount > 0),

    status VARCHAR(30) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'payment_sent',
                'completed',
                'cancelled',
                'disputed'
            )
        ),

    payment_reference TEXT,

    buyer_note TEXT,

    seller_note TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    completed_at TIMESTAMPTZ
);


-- ==========================================
-- 11. REFERRAL REWARDS
-- ==========================================

CREATE TABLE IF NOT EXISTS referral_rewards (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    referrer_id UUID NOT NULL REFERENCES users(id),

    referred_user_id UUID NOT NULL REFERENCES users(id),

    amount NUMERIC(18,2) NOT NULL DEFAULT 0
        CHECK (amount >= 0),

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'approved',
                'paid',
                'cancelled'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(referred_user_id)
);


-- ==========================================
-- 12. SUPPORT MESSAGES
-- ==========================================

CREATE TABLE IF NOT EXISTS support_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL REFERENCES users(id),

    subject VARCHAR(200),

    message TEXT NOT NULL,

    admin_reply TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'open'
        CHECK (
            status IN (
                'open',
                'answered',
                'closed'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    replied_at TIMESTAMPTZ
);


-- ==========================================
-- 13. ADMIN ACTIVITY
-- ==========================================

CREATE TABLE IF NOT EXISTS admin_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    admin_id UUID REFERENCES users(id),

    action VARCHAR(150) NOT NULL,

    details JSONB DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- ==========================================
-- 14. INDEXES
-- ==========================================

CREATE INDEX IF NOT EXISTS idx_users_phone
ON users(phone);

CREATE INDEX IF NOT EXISTS idx_users_referral
ON users(referral_code);

CREATE INDEX IF NOT EXISTS idx_wallets_user
ON wallets(user_id);

CREATE INDEX IF NOT EXISTS idx_user_packages_user
ON user_packages(user_id);

CREATE INDEX IF NOT EXISTS idx_user_packages_expiry
ON user_packages(expires_at);

CREATE INDEX IF NOT EXISTS idx_deposits_user
ON deposits(user_id);

CREATE INDEX IF NOT EXISTS idx_deposits_status
ON deposits(status);

CREATE INDEX IF NOT EXISTS idx_withdrawals_user
ON withdrawals(user_id);

CREATE INDEX IF NOT EXISTS idx_withdrawals_status
ON withdrawals(status);

CREATE INDEX IF NOT EXISTS idx_transactions_user
ON transactions(user_id);

CREATE INDEX IF NOT EXISTS idx_p2p_listings_status
ON p2p_listings(status);

CREATE INDEX IF NOT EXISTS idx_p2p_orders_buyer
ON p2p_orders(buyer_id);

CREATE INDEX IF NOT EXISTS idx_p2p_orders_seller
ON p2p_orders(seller_id);


-- ==========================================
-- 15. DEFAULT PACKAGES
-- ==========================================

INSERT INTO packages (
    name,
    duration_days,
    price,
    withdrawal_lock_days,
    description
)
VALUES
(
    'Daily',
    1,
    1000,
    1,
    'Daily package'
),
(
    'Weekly',
    7,
    1000,
    7,
    'Weekly package'
),
(
    'Monthly',
    30,
    1000,
    30,
    'Monthly package'
),
(
    'Yearly',
    365,
    1000,
    365,
    'Yearly package'
)
ON CONFLICT (name) DO NOTHING;


-- ==========================================
-- 16. ENABLE ROW LEVEL SECURITY
-- ==========================================

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE deposits ENABLE ROW LEVEL SECURITY;
ALTER TABLE withdrawals ENABLE ROW LEVEL SECURITY;
ALTER TABLE transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE p2p_listings ENABLE ROW LEVEL SECURITY;
ALTER TABLE p2p_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE referral_rewards ENABLE ROW LEVEL SECURITY;
ALTER TABLE support_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_logs ENABLE ROW LEVEL SECURITY;


-- ==========================================
-- DATABASE SETUP COMPLETE
-- ==========================================