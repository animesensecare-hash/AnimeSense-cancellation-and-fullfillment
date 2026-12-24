const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const axios = require('axios');
const crypto = require('crypto');

dotenv.config();

const app = express();

app.use(
  cors({
    origin: true,
    credentials: true
  })
);

app.use(express.json());

/*
  Shopify's app proxy passes our GET requests but was refusing POSTs.
  The theme gets a short-lived signed session through the proxy (GET),
  then sends the POST straight to this server with it.
*/
const sessionSign = data => crypto
  .createHmac('sha256', String(process.env.SHOPIFY_CLIENT_SECRET || process.env.SHOPIFY_API_SECRET || '').trim())
  .update('session:' + data)
  .digest('hex');

app.get('/apps/animesense/session', function (req, res) {
  res.set('Cache-Control', 'no-store');
  if (!verifyAppProxySignature(req)) {
    return res.json({ success: false });
  }
  const id = /^\d+$/.test(req.query.logged_in_customer_id || '') ? req.query.logged_in_customer_id : '';
  const data = id + '.' + (Date.now() + 15 * 60 * 1000);
  res.json({ success: true, session: data + '.' + sessionSign(data) });
});

app.use(function (req, res, next) {
  const [id, expires, signature] = String(req.query.session || '').split('.');
  if (req.method === 'POST' && signature && Number(expires) > Date.now()) {
    const expected = sessionSign(id + '.' + expires);
    if (signature.length === expected.length &&
        crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
      req.sessionVerified = true;
      Object.defineProperty(req, 'query', { value: { logged_in_customer_id: id }, writable: true });
    }
  }
  next();
});


/* =========================================================
   BASIC CONFIG
========================================================= */

const PORT =
  process.env.PORT || 10000;

const TEST_MODE =
  String(
    process.env.TEST_MODE || 'true'
  ).toLowerCase() === 'true';

const SHOPIFY_SHOP =
  process.env.SHOPIFY_SHOP || '';

const SHOPIFY_CLIENT_ID =
  process.env.SHOPIFY_CLIENT_ID || '';

const SHOPIFY_CLIENT_SECRET =
  process.env.SHOPIFY_CLIENT_SECRET || '';

const SHOPIFY_API_VERSION =
  process.env.SHOPIFY_API_VERSION || '2026-07';

const ADMIN_EMAIL =
  process.env.ADMIN_EMAIL || '';

const RESEND_API_KEY =
  process.env.RESEND_API_KEY || '';

const RESEND_FROM =
  process.env.RESEND_FROM ||
  'onboarding@resend.dev';


/* ---------------------------------------------------------
   QIKINK
--------------------------------------------------------- */

const QIKINK_ENVIRONMENT =
  process.env.QIKINK_ENVIRONMENT || 'sandbox';

const QIKINK_BASE_URL =
  QIKINK_ENVIRONMENT === 'live'
    ? 'https://app.qikink.com'
    : 'https://sandbox.qikink.com';

const QIKINK_CLIENT_ID =
  process.env.QIKINK_CLIENT_ID || '';

const QIKINK_CLIENT_SECRET =
  process.env.QIKINK_CLIENT_SECRET || '';

const QIKINK_ACCESS_TOKEN =
  process.env.QIKINK_ACCESS_TOKEN || '';

const QIKINK_ORDER_PREFIX =
  String(
    process.env.QIKINK_ORDER_PREFIX ||
    '618942'
  )
    .replace(/_+$/, '')
    .trim();


/* ---------------------------------------------------------
   APP PROXY SECRET
--------------------------------------------------------- */

const APP_PROXY_SECRET =
  process.env.SHOPIFY_API_SECRET ||
  process.env.SHOPIFY_CLIENT_SECRET ||
  '';


/* ---------------------------------------------------------
   PUBLIC BACKEND URL
--------------------------------------------------------- */

const ANIMESENSE_BACKEND_URL =
  (
    process.env.ANIMESENSE_BACKEND_URL ||
    'https://animesense-cancellation-and-fullfillment.onrender.com'
  ).replace(/\/+$/, '');


/* ---------------------------------------------------------
   QIKINK DASHBOARD URL
--------------------------------------------------------- */

const QIKINK_DASHBOARD_URL =
  'https://dashboard.qikink.com/dashboard';


console.log('');
console.log(
  '=============================================='
);
console.log(
  'ANIMESENSE BACKEND STARTING'
);
console.log(
  '=============================================='
);

console.log(
  'PORT:',
  PORT
);

console.log(
  'TEST MODE:',
  TEST_MODE
);

console.log(
  'SHOPIFY SHOP:',
  SHOPIFY_SHOP
);

console.log(
  'SHOPIFY API VERSION:',
  SHOPIFY_API_VERSION
);

console.log(
  'QIKINK ENVIRONMENT:',
  QIKINK_ENVIRONMENT
);

console.log(
  'QIKINK BASE URL:',
  QIKINK_BASE_URL
);

console.log(
  'QIKINK ORDER PREFIX:',
  QIKINK_ORDER_PREFIX
);

console.log(
  'QIKINK DASHBOARD:',
  QIKINK_DASHBOARD_URL
);

console.log(
  'ANIMESENSE BACKEND URL:',
  ANIMESENSE_BACKEND_URL
);

console.log(
  'RESEND API:',
  RESEND_API_KEY
    ? 'CONFIGURED'
    : 'NOT CONFIGURED'
);

console.log(
  'ADMIN EMAIL:',
  ADMIN_EMAIL
    ? 'CONFIGURED'
    : 'NOT CONFIGURED'
);

console.log(
  'RESEND FROM:',
  RESEND_FROM
);

console.log(
  '=============================================='
);

console.log('');


/* =========================================================
   HELPERS
========================================================= */

function safeString(value) {

  if (
    value === null ||
    value === undefined
  ) {
    return '';
  }

  return String(value);
}


function escapeHtml(value) {

  return safeString(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');

}


function normalizeOrderValue(value) {

  return safeString(value)
    .replace(/^#/, '')
    .trim();

}


/* =========================================================
   SECURE CANCELLATION ACTION TOKEN
========================================================= */

function base64UrlEncode(value) {

  return Buffer
    .from(value)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

}


function base64UrlDecode(value) {

  let base64 =
    safeString(value)
      .replace(/-/g, '+')
      .replace(/_/g, '/');

  while (
    base64.length % 4
  ) {
    base64 += '=';
  }

  return Buffer
    .from(
      base64,
      'base64'
    )
    .toString('utf8');

}


function createCancellationActionToken(
  orderId,
  customerId
) {

  const payload = {

    orderId:
      safeString(orderId),

    customerId:
      safeString(customerId),

    createdAt:
      Date.now()

  };


  const encodedPayload =
    base64UrlEncode(
      JSON.stringify(payload)
    );


  const signature =
    crypto
      .createHmac(
        'sha256',
        APP_PROXY_SECRET
      )
      .update(encodedPayload)
      .digest('hex');


  return (
    `${encodedPayload}.${signature}`
  );

}


function verifyCancellationActionToken(
  token
) {

  try {

    if (
      !token ||
      !APP_PROXY_SECRET
    ) {
      return null;
    }


    const parts =
      safeString(token)
        .split('.');


    if (
      parts.length !== 2
    ) {
      return null;
    }


    const encodedPayload =
      parts[0];

    const providedSignature =
      parts[1];


    const expectedSignature =
      crypto
        .createHmac(
          'sha256',
          APP_PROXY_SECRET
        )
        .update(encodedPayload)
        .digest('hex');


    if (
      providedSignature.length !==
      expectedSignature.length
    ) {
      return null;
    }


    const signaturesMatch =
      crypto.timingSafeEqual(
        Buffer.from(
          providedSignature
        ),
        Buffer.from(
          expectedSignature
        )
      );


    if (
      !signaturesMatch
    ) {
      return null;
    }


    const payload =
      JSON.parse(
        base64UrlDecode(
          encodedPayload
        )
      );


    const MAX_AGE =
      7 * 24 * 60 * 60 * 1000;


    if (
      !payload.createdAt ||
      Date.now() -
        Number(payload.createdAt) >
        MAX_AGE
    ) {
      return null;
    }


    if (
      !payload.orderId ||
      !payload.customerId
    ) {
      return null;
    }


    return payload;

  } catch (error) {

    console.error(
      'CANCELLATION TOKEN ERROR:',
      error &&
      error.message
        ? error.message
        : error
    );

    return null;

  }

}


/* =========================================================
   SHOPIFY GRAPHQL
========================================================= */

let shopifyAccessTokenCache =
  null;

let shopifyAccessTokenExpiresAt =
  0;


async function getShopifyAccessToken() {

  console.log(
    'SHOPIFY: REQUESTING ACCESS TOKEN'
  );


  if (
    shopifyAccessTokenCache &&
    Date.now() <
      shopifyAccessTokenExpiresAt
  ) {

    console.log(
      'SHOPIFY: USING CACHED ACCESS TOKEN'
    );

    return shopifyAccessTokenCache;
  }


  if (
    !SHOPIFY_SHOP ||
    !SHOPIFY_CLIENT_ID ||
    !SHOPIFY_CLIENT_SECRET
  ) {

    throw new Error(
      'Shopify client credentials are not configured.'
    );

  }


  const tokenUrl =
    `https://${SHOPIFY_SHOP}/admin/oauth/access_token`;


  const response =
    await axios.post(
      tokenUrl,
      {
        client_id:
          SHOPIFY_CLIENT_ID,

        client_secret:
          SHOPIFY_CLIENT_SECRET,

        grant_type:
          'client_credentials'
      },
      {
        timeout: 10000
      }
    );


  if (
    !response.data ||
    !response.data.access_token
  ) {

    throw new Error(
      'Shopify access token was not returned.'
    );

  }


  shopifyAccessTokenCache =
    response.data.access_token;


  shopifyAccessTokenExpiresAt =
    Date.now() +
    (
      Number(
        response.data.expires_in ||
        86399
      ) *
      1000
    ) -
    60000;


  console.log(
    'SHOPIFY: ACCESS TOKEN RECEIVED'
  );


  return shopifyAccessTokenCache;

}


async function shopifyGraphQL(
  query,
  variables
) {

  console.log(
    'SHOPIFY GRAPHQL: START'
  );


  const accessToken =
    await getShopifyAccessToken();


  const graphqlUrl =
    `https://${SHOPIFY_SHOP}/admin/api/${SHOPIFY_API_VERSION}/graphql.json`;


  const response =
    await axios.post(
      graphqlUrl,
      {
        query,
        variables:
          variables || {}
      },
      {
        headers: {
          'Content-Type':
            'application/json',

          'X-Shopify-Access-Token':
            accessToken
        },

        timeout: 15000
      }
    );


  if (
    response.data &&
    response.data.errors &&
    response.data.errors.length
  ) {

    console.error(
      'SHOPIFY GRAPHQL ERRORS:',
      JSON.stringify(
        response.data.errors
      )
    );


    throw new Error(
      response.data.errors
        .map(function (error) {
          return error.message;
        })
        .join('; ')
    );

  }


  console.log(
    'SHOPIFY GRAPHQL: SUCCESS'
  );


  return response.data.data;

}


/* =========================================================
   SHOPIFY CUSTOMER ORDERS
========================================================= */

async function getCustomerOrders(
  customerId
) {

  console.log(
    'SHOPIFY: GET CUSTOMER ORDERS'
  );


  const customerGid =
    `gid://shopify/Customer/${customerId}`;


  console.log(
    'CUSTOMER GID CREATED'
  );


  const query = `
    query GetCustomerOrders($id: ID!) {

      customer(id: $id) {

        id

        displayName

        firstName

        lastName

        email

        orders(
          first: 100,
          sortKey: CREATED_AT,
          reverse: true
        ) {

          nodes {

            id

            name

            legacyResourceId

            createdAt

            displayFinancialStatus

            displayFulfillmentStatus

            cancelledAt

            tags

            currentSubtotalPriceSet {
              shopMoney {
                amount
                currencyCode
              }
            }

            totalPriceSet {
              shopMoney {
                amount
                currencyCode
              }
            }

            shippingAddress {
              name
              firstName
              lastName
              company
              address1
              address2
              city
              province
              provinceCode
              zip
              country
              countryCodeV2
              phone
            }

          }

        }

      }

    }
  `;


  const data =
    await shopifyGraphQL(
      query,
      {
        id:
          customerGid
      }
    );


  console.log(
    'CUSTOMER ORDERS REQUEST FINISHED'
  );


  if (
    !data ||
    !data.customer
  ) {

    return null;

  }


  return data.customer;

}


/* =========================================================
   SHOPIFY ORDER TAGS
========================================================= */

async function updateShopifyOrderTags(
  orderGid,
  tags
) {

  const mutation = `
    mutation UpdateOrderTags(
      $id: ID!,
      $tags: [String!]!
    ) {

      tagsAdd(
        id: $id,
        tags: $tags
      ) {

        userErrors {
          field
          message
        }

      }

    }
  `;


  const data =
    await shopifyGraphQL(
      mutation,
      {
        id:
          orderGid,

        tags:
          tags
      }
    );


  const errors =
    data &&
    data.tagsAdd &&
    data.tagsAdd.userErrors
      ? data.tagsAdd.userErrors
      : [];


  if (
    errors.length
  ) {

    throw new Error(
      errors
        .map(function (error) {
          return error.message;
        })
        .join('; ')
    );

  }


  return true;

}


/* =========================================================
   SHOPIFY ORDER CANCELLATION
========================================================= */

function sleep(
  milliseconds
) {

  return new Promise(
    function (resolve) {

      setTimeout(
        resolve,
        milliseconds
      );

    }
  );

}


async function getShopifyOrderCancellationStatus(
  orderGid
) {

  const query = `
    query GetOrderCancellationStatus(
      $id: ID!
    ) {

      order(id: $id) {

        id

        name

        cancelledAt

      }

    }
  `;


  const data =
    await shopifyGraphQL(
      query,
      {
        id:
          orderGid
      }
    );


  return (
    data &&
    data.order
      ? data.order
      : null
  );

}


async function waitForShopifyCancellationJob(
  jobId,
  orderGid
) {

  console.log(
    'SHOPIFY CANCELLATION JOB:',
    jobId
  );


  const MAX_WAIT_MS =
    30000;

  const POLL_INTERVAL_MS =
    1500;

  const startedAt =
    Date.now();


  while (
    Date.now() -
      startedAt <
      MAX_WAIT_MS
  ) {

    const query = `
      query GetCancellationJob(
        $id: ID!
      ) {

        job(id: $id) {

          id

          done

        }

      }
    `;


    const data =
      await shopifyGraphQL(
        query,
        {
          id:
            jobId
        }
      );


    const job =
      data &&
      data.job
        ? data.job
        : null;


    if (
      !job
    ) {

      throw new Error(
        'Shopify cancellation job could not be found.'
      );

    }


    console.log(
      'SHOPIFY CANCELLATION JOB DONE:',
      job.done
    );


    if (
      job.done
    ) {

      break;

    }


    await sleep(
      POLL_INTERVAL_MS
    );

  }


  const finalOrder =
    await getShopifyOrderCancellationStatus(
      orderGid
    );


  console.log(
    'SHOPIFY FINAL CANCELLED AT:',
    finalOrder &&
    finalOrder.cancelledAt
      ? finalOrder.cancelledAt
      : 'NOT CANCELLED'
  );


  if (
    !finalOrder
  ) {

    throw new Error(
      'Shopify order could not be found after cancellation job.'
    );

  }


  if (
    !finalOrder.cancelledAt
  ) {

    throw new Error(
      'Shopify cancellation job finished, but the order is not marked as cancelled.'
    );

  }


  return finalOrder;

}


async function cancelShopifyOrder(
  orderGid,
  refund,
  restock
) {

  console.log(
    'SHOPIFY: STARTING ORDER CANCELLATION'
  );


  const mutation = `
    mutation CancelOrder(
      $orderId: ID!,
      $refundMethod: OrderCancelRefundMethodInput!,
      $restock: Boolean!,
      $reason: OrderCancelReason!
    ) {

      orderCancel(
        orderId: $orderId,
        refundMethod: $refundMethod,
        restock: $restock,
        reason: $reason
      ) {

        job {
          id
          done
        }

        orderCancelUserErrors {
          field
          message
          code
        }

        userErrors {
          field
          message
        }

      }

    }
  `;


  const refundMethod = {

    originalPaymentMethodsRefund:
      Boolean(refund)

  };


  console.log(
    'SHOPIFY REFUND METHOD:',
    JSON.stringify(
      refundMethod
    )
  );


  const data =
    await shopifyGraphQL(
      mutation,
      {
        orderId:
          orderGid,

        refundMethod:
          refundMethod,

        restock:
          Boolean(restock),

        reason:
          'CUSTOMER'
      }
    );


  if (
    !data ||
    !data.orderCancel
  ) {

    throw new Error(
      'Shopify did not return an order cancellation result.'
    );

  }


  const cancellationResult =
    data.orderCancel;


  const cancellationErrors =
    cancellationResult.orderCancelUserErrors ||
    [];


  const userErrors =
    cancellationResult.userErrors ||
    [];


  const errors =
    [
      ...cancellationErrors,
      ...userErrors
    ];


  if (
    errors.length
  ) {

    throw new Error(
      errors
        .map(function (error) {
          return error.message;
        })
        .join('; ')
    );

  }


  const job =
    cancellationResult.job;


  if (
    !job ||
    !job.id
  ) {

    throw new Error(
      'Shopify did not return a cancellation job.'
    );

  }


  console.log(
    'SHOPIFY CANCELLATION JOB ID:',
    job.id
  );


  console.log(
    'SHOPIFY CANCELLATION JOB INITIAL DONE:',
    job.done
  );


  /*
     Shopify orderCancel is asynchronous.

     We therefore wait for the cancellation job
     and then verify cancelledAt on the actual order.

     The approved tag will NOT be added until
     this verification succeeds.
  */

  const finalOrder =
    await waitForShopifyCancellationJob(
      job.id,
      orderGid
    );


  console.log(
    'SHOPIFY ORDER CANCELLATION VERIFIED'
  );


  return {

    ...cancellationResult,

    verified:
      true,

    cancelledAt:
      finalOrder.cancelledAt

  };

}


/* =========================================================
   APP PROXY SIGNATURE VERIFICATION
========================================================= */

function verifyAppProxySignature(
  req
) {
  if (req.sessionVerified) return true;

  const provided = String(req.query.signature || '');

  const message = Object.keys(req.query)
    .filter(key => key !== 'signature')
    .sort()
    .map(key => `${key}=${[].concat(req.query[key]).join(',')}`)
    .join('');

  const secrets = [
    process.env.SHOPIFY_API_SECRET,
    process.env.SHOPIFY_CLIENT_SECRET
  ].map(value => String(value || '').trim()).filter(Boolean);

  const valid = secrets.some(secret => {
    const digest = crypto.createHmac('sha256', secret).update(message).digest('hex');
    return provided.length === digest.length &&
      crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(digest));
  });

  console.log('APP PROXY VERIFICATION RESULT:', valid);

  return valid;
}


/* =========================================================
   QIKINK TOKEN
========================================================= */

let qikinkTokenCache =
  QIKINK_ACCESS_TOKEN || '';

let qikinkTokenExpiresAt =
  QIKINK_ACCESS_TOKEN
    ? Date.now() + 3600000
    : 0;


async function getQikinkToken() {

  console.log(
    'QIKINK: TOKEN CHECK'
  );


  if (
    qikinkTokenCache &&
    Date.now() <
      qikinkTokenExpiresAt
  ) {

    console.log(
      'QIKINK: USING CACHED TOKEN'
    );

    return qikinkTokenCache;

  }


  if (
    !QIKINK_CLIENT_ID ||
    !QIKINK_CLIENT_SECRET
  ) {

    throw new Error(
      'Qikink credentials are not configured.'
    );

  }


  console.log(
    'QIKINK: REQUESTING NEW TOKEN'
  );


  const tokenUrl =
    `${QIKINK_BASE_URL}/api/token`;


  const formData =
    new URLSearchParams();


  formData.append(
    'ClientId',
    QIKINK_CLIENT_ID
  );


  formData.append(
    'client_secret',
    QIKINK_CLIENT_SECRET
  );


  console.log(
    'QIKINK: TOKEN REQUEST URL:',
    tokenUrl
  );


  const response =
    await axios.post(
      tokenUrl,
      formData.toString(),
      {
        headers: {
          'Content-Type':
            'application/x-www-form-urlencoded'
        },

        timeout: 10000
      }
    );


  console.log(
    'QIKINK: TOKEN RESPONSE RECEIVED'
  );


  console.log(
    'QIKINK: TOKEN RESPONSE STATUS:',
    response.status
  );


  const token =
    response.data &&
    (
      response.data.Accesstoken ||
      response.data.access_token ||
      response.data.token
    );


  if (
    !token
  ) {

    console.error(
      'QIKINK: TOKEN RESPONSE:',
      JSON.stringify(
        response.data
      )
    );


    throw new Error(
      'Qikink token was not returned.'
    );

  }


  qikinkTokenCache =
    token;


  qikinkTokenExpiresAt =
    Date.now() +
    (
      Number(
        response.data.expires_in ||
        3600
      ) *
      1000
    ) -
    60000;


  console.log(
    'QIKINK: TOKEN RECEIVED'
  );


  return qikinkTokenCache;

}


/* =========================================================
   QIKINK GET
========================================================= */

async function qikinkGet(
  path,
  params
) {

  console.log(
    'QIKINK GET:',
    path,
    JSON.stringify(
      params || {}
    )
  );


  const token =
    await getQikinkToken();


  const response =
    await axios.get(
      `${QIKINK_BASE_URL}${path}`,
      {
        params:
          params || {},

        headers: {

          ClientId:
            QIKINK_CLIENT_ID,

          Accesstoken:
            token,

          Accept:
            'application/json'

        },

        timeout: 10000
      }
    );


  console.log(
    'QIKINK GET SUCCESS:',
    path
  );


  return response.data;

}


/* =========================================================
   BUILD EXPECTED QIKINK ORDER NUMBER
========================================================= */

function buildExpectedQikinkOrderNumber(
  shopifyOrder
) {

  const shopifyOrderNumber =
    normalizeOrderValue(
      shopifyOrder &&
      shopifyOrder.name
        ? shopifyOrder.name
        : ''
    );


  if (
    !shopifyOrderNumber
  ) {
    return '';
  }


  return (
    `${QIKINK_ORDER_PREFIX}_${shopifyOrderNumber}`
  );

}


/* =========================================================
   MANUAL QIKINK INFORMATION
========================================================= */

function getManualQikinkInfo(
  shopifyOrder
) {

  const expectedOrderNumber =
    buildExpectedQikinkOrderNumber(
      shopifyOrder
    );


  return {

    expectedOrderNumber:
      expectedOrderNumber,

    status:
      'MANUAL CHECK REQUIRED'

  };

}


/* =========================================================
   RESEND MERCHANT EMAIL
========================================================= */

/* Payment details for the merchant email, so refunds can be issued in Razorpay. */
async function buildPaymentBlock(legacyId) {
  let rows;
  try {
    const order = (await shopifyGraphQL(
      `query Payment($id: ID!) {
        order(id: $id) {
          tags
          displayFinancialStatus
          totalPriceSet { shopMoney { amount } }
        }
      }`,
      { id: 'gid://shopify/Order/' + legacyId }
    )).order;
    const tags = order.tags || [];
    const paymentTag = tags.find(tag => tag.startsWith('rzp-pay_'));
    const prepaid = Boolean(paymentTag) || tags.includes('animesense-prepaid');
    const type = prepaid
      ? 'PREPAID (Razorpay)'
      : tags.includes('animesense-cod') || order.displayFinancialStatus === 'PENDING'
        ? 'CASH ON DELIVERY'
        : 'PAID ONLINE (check the order in Shopify)';
    rows = [
      ['Payment type', type],
      ['Order total', 'Rs. ' + order.totalPriceSet.shopMoney.amount],
      ['Razorpay payment ID', paymentTag ? paymentTag.slice(4) : 'None'],
      ['Refund', prepaid
        ? 'Issue manually in Razorpay after cancelling'
        : type === 'CASH ON DELIVERY' ? 'Nothing to refund' : 'Check before refunding']
    ];
  } catch (error) {
    console.error('PAYMENT DETAILS ERROR:', error.message);
    rows = [['Payment type', 'Could not be read. Check the order in Shopify before refunding.']];
  }
  return '<div style="max-width:600px;margin:16px auto;padding:16px;border:2px solid #7c3aed;background:#fff;color:#111;font-family:Arial,sans-serif">' +
    rows.map(([label, value]) => `<p style="margin:6px 0"><strong>${label}:</strong> ${escapeHtml(value)}</p>`).join('') +
    '</div>';
}


async function sendCancellationEmail(
  shopifyOrder,
  customerId
) {

  console.log(
    'RESEND: STARTING CANCELLATION EMAIL'
  );


  if (
    !ADMIN_EMAIL ||
    !RESEND_API_KEY ||
    !RESEND_FROM
  ) {

    console.error(
      'RESEND: EMAIL CONFIGURATION MISSING'
    );


    return {

      sent: false,

      error:
        'Resend email configuration is missing.'

    };

  }


  /* --------------------------------------------------
     CUSTOMER
  -------------------------------------------------- */

  const customer =
    shopifyOrder.customer || {};


  const customerName =
    customer.displayName ||
    shopifyOrder.customerName ||
    (
      [
        customer.firstName,
        customer.lastName
      ]
        .filter(Boolean)
        .join(' ')
    ) ||
    'Unknown';


  const customerEmail =
    customer.email ||
    shopifyOrder.customerEmail ||
    'Unknown';


  const customerPhone =
    customer.phone ||
    shopifyOrder.customerPhone ||
    (
      shopifyOrder.shippingAddress &&
      shopifyOrder.shippingAddress.phone
        ? shopifyOrder.shippingAddress.phone
        : 'Not provided'
    );


  /* --------------------------------------------------
     SHOPIFY ORDER
  -------------------------------------------------- */

  const orderName =
    shopifyOrder.name ||
    'Unknown';


  const shopifyOrderId =
    shopifyOrder.legacyResourceId ||
    shopifyOrder.id ||
    'Unknown';


  /* --------------------------------------------------
     SHIPPING ADDRESS
  -------------------------------------------------- */

  const address =
    shopifyOrder.shippingAddress ||
    {};


  const addressName =
    address.name ||
    customerName;


  const addressLine1 =
    address.address1 ||
    'Not provided';


  const addressLine2 =
    address.address2 ||
    '';


  const addressCity =
    address.city ||
    '';


  const addressProvince =
    address.province ||
    '';


  const addressZip =
    address.zip ||
    '';


  const addressCountry =
    address.country ||
    '';


  /* --------------------------------------------------
     QIKINK EXPECTED ORDER
  -------------------------------------------------- */

  const qikinkInfo =
    getManualQikinkInfo(
      shopifyOrder
    );


  const expectedQikinkOrder =
    qikinkInfo.expectedOrderNumber ||
    'Not available';


  /* --------------------------------------------------
     SECURE ACTION TOKEN
  -------------------------------------------------- */

  const actionToken =
    createCancellationActionToken(
      shopifyOrder.legacyResourceId ||
      shopifyOrder.id,

      customerId
    );


  const cancelledUrl =
    `${ANIMESENSE_BACKEND_URL}/api/cancellation-action?decision=cancelled&token=${encodeURIComponent(actionToken)}`;


  const notCancelledUrl =
    `${ANIMESENSE_BACKEND_URL}/api/cancellation-action?decision=not_cancelled&token=${encodeURIComponent(actionToken)}`;


  /* --------------------------------------------------
     ESCAPE VALUES
  -------------------------------------------------- */

  const safeOrderName =
    escapeHtml(
      orderName
    );


  const safeCustomerName =
    escapeHtml(
      customerName
    );


  const safeCustomerEmail =
    escapeHtml(
      customerEmail
    );


  const safeCustomerPhone =
    escapeHtml(
      customerPhone
    );


  const safeShopifyOrderId =
    escapeHtml(
      shopifyOrderId
    );


  const safeAddressName =
    escapeHtml(
      addressName
    );


  const safeAddressLine1 =
    escapeHtml(
      addressLine1
    );


  const safeAddressLine2 =
    escapeHtml(
      addressLine2
    );


  const safeAddressCity =
    escapeHtml(
      addressCity
    );


  const safeAddressProvince =
    escapeHtml(
      addressProvince
    );


  const safeAddressZip =
    escapeHtml(
      addressZip
    );


  const safeAddressCountry =
    escapeHtml(
      addressCountry
    );


  const safeQikinkOrder =
    escapeHtml(
      expectedQikinkOrder
    );


  const safeCancelledUrl =
    escapeHtml(
      cancelledUrl
    );


  const safeNotCancelledUrl =
    escapeHtml(
      notCancelledUrl
    );


  const safeQikinkDashboardUrl =
    escapeHtml(
      QIKINK_DASHBOARD_URL
    );


  /* --------------------------------------------------
     SUBJECT
  -------------------------------------------------- */

  const subject =
    `ANIMESENSE - Cancellation Request ${orderName}`;


  /* --------------------------------------------------
     EMAIL HTML
  -------------------------------------------------- */

  const paymentBlock = await buildPaymentBlock(
    shopifyOrder.legacyResourceId
  );


  const html = `
<!DOCTYPE html>

<html>

<head>

  <meta charset="UTF-8">

  <meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
  >

  <title>
    AnimeSense Cancellation Request
  </title>

</head>


<body
  style="
    margin:0;
    padding:0;
    background:#f4f4f4;
    font-family:Arial,Helvetica,sans-serif;
    color:#111111;
  "
>

  <div
    style="
      max-width:700px;
      margin:30px auto;
      background:#ffffff;
      border:1px solid #dddddd;
      border-radius:10px;
      overflow:hidden;
    "
  >

    <!-- HEADER -->

    <div
      style="
        background:#111111;
        padding:24px 28px;
      "
    >

      <div
        style="
          color:#ffffff;
          font-size:28px;
          font-weight:800;
          letter-spacing:2px;
        "
      >
        ANIMESENSE
      </div>

      <div
        style="
          color:#ffffff;
          font-size:18px;
          margin-top:8px;
        "
      >
        New Cancellation Request
      </div>

    </div>


    <!-- MAIN -->

    <div
      style="
        padding:28px;
      "
    >

      <h2
        style="
          margin:0 0 12px 0;
          font-size:22px;
        "
      >
        Customer requested cancellation
      </h2>


      <p
        style="
          margin:0 0 25px 0;
          color:#555555;
          line-height:1.6;
        "
      >
        A customer has submitted a cancellation
        request from their AnimeSense account.
      </p>


      <!-- CUSTOMER DETAILS -->

      <div
        style="
          border:1px solid #dddddd;
          border-radius:8px;
          overflow:hidden;
          margin-bottom:22px;
        "
      >

        <div
          style="
            background:#f7f7f7;
            padding:14px 16px;
            font-size:17px;
            font-weight:700;
          "
        >
          Customer Details
        </div>


        <table
          width="100%"
          cellpadding="0"
          cellspacing="0"
          style="border-collapse:collapse;"
        >

          <tr>

            <td
              style="
                padding:12px 16px;
                width:42%;
                font-weight:700;
                border-top:1px solid #eeeeee;
              "
            >
              Name
            </td>

            <td
              style="
                padding:12px 16px;
                border-top:1px solid #eeeeee;
              "
            >
              ${safeCustomerName}
            </td>

          </tr>


          <tr>

            <td
              style="
                padding:12px 16px;
                font-weight:700;
                border-top:1px solid #eeeeee;
              "
            >
              Email
            </td>

            <td
              style="
                padding:12px 16px;
                border-top:1px solid #eeeeee;
              "
            >

              <a
                href="mailto:${safeCustomerEmail}"
                style="color:#111111;"
              >
                ${safeCustomerEmail}
              </a>

            </td>

          </tr>


          <tr>

            <td
              style="
                padding:12px 16px;
                font-weight:700;
                border-top:1px solid #eeeeee;
              "
            >
              Phone
            </td>

            <td
              style="
                padding:12px 16px;
                border-top:1px solid #eeeeee;
              "
            >
              ${safeCustomerPhone}
            </td>

          </tr>


          <tr>

            <td
              style="
                padding:12px 16px;
                font-weight:700;
                border-top:1px solid #eeeeee;
              "
            >
              Shopify Order
            </td>

            <td
              style="
                padding:12px 16px;
                border-top:1px solid #eeeeee;
              "
            >
              ${safeOrderName}
            </td>

          </tr>


          <tr>

            <td
              style="
                padding:12px 16px;
                font-weight:700;
                border-top:1px solid #eeeeee;
              "
            >
              Shopify Order ID
            </td>

            <td
              style="
                padding:12px 16px;
                border-top:1px solid #eeeeee;
              "
            >
              ${safeShopifyOrderId}
            </td>

          </tr>

        </table>

      </div>


      <!-- CUSTOMER ADDRESS -->

      <div
        style="
          border:1px solid #dddddd;
          border-radius:8px;
          overflow:hidden;
          margin-bottom:22px;
        "
      >

        <div
          style="
            background:#f7f7f7;
            padding:14px 16px;
            font-size:17px;
            font-weight:700;
          "
        >
          Customer Address
        </div>


        <div
          style="
            padding:16px;
            line-height:1.7;
            color:#333333;
          "
        >

          <strong>
            ${safeAddressName}
          </strong>

          <br>

          ${safeAddressLine1}

          ${
            safeAddressLine2
              ? `<br>${safeAddressLine2}`
              : ''
          }

          ${
            safeAddressCity
              ? `<br>${safeAddressCity}`
              : ''
          }

          ${
            safeAddressProvince
              ? `, ${safeAddressProvince}`
              : ''
          }

          ${
            safeAddressZip
              ? ` - ${safeAddressZip}`
              : ''
          }

          ${
            safeAddressCountry
              ? `<br>${safeAddressCountry}`
              : ''
          }

        </div>

      </div>


      <!-- QIKINK MANUAL CHECK -->

      <div
        style="
          border:2px solid #111111;
          border-radius:8px;
          overflow:hidden;
          margin-bottom:25px;
        "
      >

        <div
          style="
            background:#111111;
            color:#ffffff;
            padding:15px 16px;
            font-size:18px;
            font-weight:700;
          "
        >
          MANUAL QIKINK CHECK REQUIRED
        </div>


        <div
          style="
            padding:20px;
            line-height:1.7;
            color:#333333;
          "
        >

          <p
            style="
              margin:0 0 15px 0;
              font-size:16px;
            "
          >
            Please manually check this order in
            Qikink before taking any action.
          </p>


          <p
            style="
              margin:0 0 20px 0;
            "
          >

            <strong>
              Expected Qikink Order No.:
            </strong>

            ${safeQikinkOrder}

          </p>


          <!-- QIKINK DASHBOARD BUTTON -->

          <div
            style="
              text-align:center;
              margin:20px 0 25px 0;
            "
          >

            <a
              href="${safeQikinkDashboardUrl}"
              target="_blank"
              style="
                display:inline-block;
                background:#2563eb;
                color:#ffffff;
                text-decoration:none;
                padding:15px 26px;
                border-radius:7px;
                font-size:16px;
                font-weight:700;
                letter-spacing:0.2px;
              "
            >
              OPEN QIKINK DASHBOARD
            </a>

          </div>


          <p
            style="
              margin:0;
              background:#fff8e1;
              border-left:4px solid #111111;
              padding:14px;
            "
          >

            Open Qikink and check whether this
            order is cancellable.

            <br><br>

            <strong>
              If it is cancellable, manually cancel
              the order in Qikink first.
            </strong>

            <br><br>

            After you have manually cancelled it,
            click the green button below.

            <br><br>

            If the Qikink order cannot be cancelled
            or you did not cancel it, click the red
            button instead.

          </p>

        </div>

      </div>


      <!-- ACTION WARNING -->

      <div
        style="
          margin-bottom:18px;
          padding:14px;
          background:#f7f7f7;
          border-radius:7px;
          text-align:center;
          color:#555555;
          font-size:13px;
          line-height:1.6;
        "
      >

        <strong>
          IMPORTANT:
        </strong>

        Do not click
        <strong>QIKINK CANCELLED</strong>
        until the order has actually been cancelled
        in Qikink.

      </div>


      <!-- BUTTONS -->

      <div
        style="
          text-align:center;
          margin-bottom:25px;
        "
      >

        <a
          href="${safeCancelledUrl}"
          style="
            display:inline-block;
            background:#168a45;
            color:#ffffff;
            text-decoration:none;
            padding:16px 24px;
            border-radius:7px;
            font-size:16px;
            font-weight:700;
            margin:5px;
          "
        >
          QIKINK CANCELLED
        </a>


        <a
          href="${safeNotCancelledUrl}"
          style="
            display:inline-block;
            background:#c62828;
            color:#ffffff;
            text-decoration:none;
            padding:16px 24px;
            border-radius:7px;
            font-size:16px;
            font-weight:700;
            margin:5px;
          "
        >
          QIKINK NOT CANCELLED
        </a>

      </div>


      <p
        style="
          margin:20px 0 0 0;
          color:#777777;
          font-size:13px;
          line-height:1.6;
          text-align:center;
        "
      >
        This cancellation request was created
        automatically by the AnimeSense customer
        cancellation system.
      </p>

    </div>

  </div>

</body>

</html>
`;


  /* --------------------------------------------------
     RESEND
  -------------------------------------------------- */

  console.log(
    'RESEND: SENDING EMAIL THROUGH HTTPS API'
  );


  try {

    const response =
      await axios.post(
        'https://api.resend.com/emails',
        {

          from:
            RESEND_FROM,

          to:
            [
              ADMIN_EMAIL
            ],

          subject:
            subject,

          html: html.replace(/<body[^>]*>/, body => body + paymentBlock)

        },
        {

          headers: {

            Authorization:
              `Bearer ${RESEND_API_KEY}`,

            'Content-Type':
              'application/json'

          },

          timeout:10000

        }
      );


    console.log(
      'RESEND: EMAIL SENT'
    );


    console.log(
      'RESEND RESPONSE:',
      JSON.stringify(
        response.data
      )
    );


    return {

      sent:
        true,

      id:
        response.data &&
        response.data.id
          ? response.data.id
          : null

    };


  } catch (error) {

    console.error(
      'RESEND: EMAIL FAILED'
    );


    console.error(
      'RESEND ERROR STATUS:',
      error &&
      error.response &&
      error.response.status
        ? error.response.status
        : 'unknown'
    );


    console.error(
      'RESEND ERROR:',
      error &&
      error.response &&
      error.response.data
        ? JSON.stringify(
            error.response.data
          )
        : (
            error &&
            error.message
              ? error.message
              : String(error)
          )
    );


    return {

      sent:
        false,

      error:
        error &&
        error.response &&
        error.response.data
          ? error.response.data
          : (
              error &&
              error.message
                ? error.message
                : String(error)
            )

    };

  }

}


/* =========================================================
   ROOT
========================================================= */

app.get(
  '/',
  function (req, res) {

    res.status(200).send(
      'ANIMESENSE backend running'
    );

  }
);


/* =========================================================
   HEALTH
========================================================= */

app.get(
  '/health',
  function (req, res) {

    res.status(200).json({

      ok:
        true,

      testMode:
        TEST_MODE,

      shopifyApiVersion:
        SHOPIFY_API_VERSION,

      qikinkEnvironment:
        QIKINK_ENVIRONMENT,

      qikinkOrderPrefix:
        QIKINK_ORDER_PREFIX,

      animesenseBackendUrl:
        ANIMESENSE_BACKEND_URL,

      resendConfigured:
        Boolean(
          RESEND_API_KEY
        ),

      adminEmailConfigured:
        Boolean(
          ADMIN_EMAIL
        )

    });

  }
);


/* =========================================================
   SHOPIFY TEST
========================================================= */

app.get(
  '/api/shopify/test',
  async function (req, res) {

    try {

      const data =
        await shopifyGraphQL(`
          query {
            shop {
              id
              name
              myshopifyDomain
            }
          }
        `);


      res.status(200).json({

        ok:
          true,

        shop:
          data &&
          data.shop
            ? data.shop
            : null

      });


    } catch (error) {

      console.error(
        'SHOPIFY TEST ERROR:',
        error &&
        error.message
          ? error.message
          : error
      );


      res.status(500).json({

        ok:
          false,

        error:
          error &&
          error.message
            ? error.message
            : String(error)

      });

    }

  }
);


/* =========================================================
   APP PROXY HEALTH
========================================================= */

app.get(
  '/apps/animesense/health',
  function (req, res) {

    res.status(200).json({

      ok:
        true,

      message:
        'AnimeSense App Proxy is working.',
      signatureValid:
        verifyAppProxySignature(req)

    });

  }
);


/* =========================================================
   CUSTOMER CANCELLATION REQUEST
========================================================= */

app.post(
  [
    '/cancel-order',
    '/api/proxy/cancellation/request',
    '/apps/animesense/cancel-order'
  ],

  async function (req, res) {

    console.log('');

    console.log(
      '=============================================='
    );

    console.log(
      'CANCELLATION ROUTE STARTED'
    );

    console.log(
      '=============================================='
    );


    try {

      console.log(
        'CANCELLATION SHOP:',
        req.query.shop
      );


      console.log(
        'CANCELLATION CUSTOMER:',
        req.query.logged_in_customer_id
      );


      console.log(
        'CANCELLATION ORDER:',
        req.body &&
        req.body.order_id
          ? req.body.order_id
          : req.query.order_id
      );


      /* -----------------------------------------
         APP PROXY VERIFY
      ----------------------------------------- */

      console.log(
        'ABOUT TO VERIFY APP PROXY'
      );


      if (
        !verifyAppProxySignature(req)
      ) {

        console.log(
          'APP PROXY VERIFICATION FAILED'
        );


        return res.status(200).json({

          ok:
            false,

          error:
            'Invalid Shopify App Proxy signature.'

        });

      }


      console.log(
        'APP PROXY VERIFICATION PASSED'
      );


      /* -----------------------------------------
         CUSTOMER LOGIN
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 1: CUSTOMER LOGIN CHECK'
      );


      const customerId =
        req.query.logged_in_customer_id;


      if (
        !customerId
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'Please log in to your account.'

        });

      }


      console.log(
        'CUSTOMER LOGIN CHECK PASSED'
      );


      /* -----------------------------------------
         ORDER ID
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 2: ORDER ID CHECK'
      );


      const orderId =
        req.body &&
        (
          req.body.order_id ||
          req.body.orderId
        )
          ? (
              req.body.order_id ||
              req.body.orderId
            )
          : req.query.order_id;


      console.log(
        'ORDER ID:',
        orderId
      );


      if (
        !orderId
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'Order ID is required.'

        });

      }


      /* -----------------------------------------
         CUSTOMER ORDERS
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 3: GET CUSTOMER ORDERS'
      );


      const customer =
        await getCustomerOrders(
          customerId
        );


      if (
        !customer
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'Customer could not be found.'

        });

      }


      console.log(
        'CUSTOMER FOUND:',
        customer.displayName
      );


      /* -----------------------------------------
         FIND ORDER
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 4: FIND ORDER'
      );


      const requestedOrder =
        customer.orders.nodes.find(
          function (order) {

            return (

              safeString(
                order.legacyResourceId
              ) ===
              safeString(orderId)

              ||

              safeString(
                order.id
              ) ===
              safeString(orderId)

              ||

              safeString(
                order.name
              )
                .replace(/^#/, '') ===
              safeString(orderId)
                .replace(/^#/, '')

            );

          }
        );


      if (
        !requestedOrder
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'Order not found in your account.'

        });

      }


      requestedOrder.customer =
        customer;


      requestedOrder.customerName =
        customer.displayName ||
        (
          [
            customer.firstName,
            customer.lastName
          ]
            .filter(Boolean)
            .join(' ')
        );


      requestedOrder.customerDisplayName =
        customer.displayName;


      requestedOrder.customerEmail =
        customer.email || '';


      console.log(
        'ORDER FOUND:',
        requestedOrder.name
      );


      /* -----------------------------------------
         SHOPIFY CANCELLATION CHECK
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 5: CHECK SHOPIFY CANCELLATION'
      );


      if (
        requestedOrder.cancelledAt
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'This order is already cancelled.'

        });

      }


      /* -----------------------------------------
         EXISTING REQUEST
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 6: CHECK EXISTING REQUEST'
      );


      const existingTags =
        requestedOrder.tags || [];


      const alreadyRequested =
        existingTags.includes(
          'animesense-cancel-requested'
        );


      const alreadyApproved =
        existingTags.includes(
          'animesense-cancel-approved'
        );


      const alreadyRejected =
        existingTags.includes(
          'animesense-cancel-rejected'
        );


      console.log(
        'EXISTING CANCELLATION STATUS:',
        alreadyRequested
          ? 'REQUESTED'
          : (
              alreadyApproved
                ? 'APPROVED'
                : (
                    alreadyRejected
                      ? 'REJECTED'
                      : null
                  )
            )
      );


      if (
        alreadyRequested
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'A cancellation request has already been submitted for this order.'

        });

      }


      if (
        alreadyApproved
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'This order has already been approved for cancellation.'

        });

      }


      if (
        alreadyRejected
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'This cancellation request has already been rejected.'

        });

      }


      /* -----------------------------------------
         FULFILLMENT
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 7: CHECK FULFILLMENT'
      );


      const fulfillmentStatus =
        safeString(
          requestedOrder.displayFulfillmentStatus
        ).toUpperCase();


      console.log(
        'FULFILLMENT STATUS:',
        fulfillmentStatus
      );


      if (
        fulfillmentStatus ===
        'FULFILLED'
      ) {

        return res.status(200).json({

          ok:
            false,

          error:
            'This order has already been fulfilled and cannot be cancelled.'

        });

      }


      /* -----------------------------------------
         QIKINK
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 8: QIKINK MANUAL CHECK'
      );


      const expectedQikinkOrder =
        buildExpectedQikinkOrderNumber(
          requestedOrder
        );


      console.log(
        'QIKINK EXPECTED ORDER NUMBER:',
        expectedQikinkOrder
      );


      console.log(
        'QIKINK API WILL NOT BE CALLED.'
      );


      console.log(
        'MERCHANT MUST MANUALLY CHECK QIKINK.'
      );


      /* -----------------------------------------
         SAVE REQUEST
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 9: SAVE REQUEST'
      );


      await updateShopifyOrderTags(
        requestedOrder.id,
        [
          'animesense-cancel-requested'
        ]
      );


      console.log(
        'CANCELLATION REQUEST TAG ADDED'
      );


      /* -----------------------------------------
         SEND EMAIL
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 10: SEND MERCHANT EMAIL'
      );


      sendCancellationEmail(
        requestedOrder,
        customerId
      )
        .then(
          function (emailResult) {

            console.log(
              'EMAIL RESULT:',
              JSON.stringify(
                emailResult
              )
            );

          }
        )
        .catch(
          function (emailError) {

            console.error(
              'CANCELLATION EMAIL ERROR:',
              emailError &&
              emailError.message
                ? emailError.message
                : emailError
            );

          }
        );


      /* -----------------------------------------
         CUSTOMER RESPONSE
      ----------------------------------------- */

      console.log(
        'CANCELLATION STEP 11: RETURN SUCCESS'
      );


      return res.status(200).json({

        ok:
          true,

        message:
          'Your cancellation request has been submitted. We will review your request and update your order status.',

        orderId:
          requestedOrder.legacyResourceId,

        orderName:
          requestedOrder.name,

        emailStarted:
          true

      });


    } catch (error) {

      console.error('');

      console.error(
        '=============================================='
      );

      console.error(
        'CANCELLATION ROUTE ERROR'
      );

      console.error(
        '=============================================='
      );

      console.error(
        error &&
        error.stack
          ? error.stack
          : error
      );


      return res.status(200).json({

        ok:
          false,

        error:
          error &&
          error.message
            ? error.message
            : 'Cancellation request failed.'

      });

    }

  }
);


/* =========================================================
   MERCHANT EMAIL ACTION
========================================================= */

app.get(
  '/api/cancellation-action',
  async function (req, res) {

    console.log('');

    console.log(
      '=============================================='
    );

    console.log(
      'MERCHANT CANCELLATION ACTION'
    );

    console.log(
      '=============================================='
    );


    try {

      const decision =
        safeString(
          req.query.decision
        );


      const token =
        safeString(
          req.query.token
        );


      console.log(
        'MERCHANT DECISION:',
        decision
      );


      if (
        decision !== 'cancelled' &&
        decision !== 'not_cancelled'
      ) {

        return res.status(400).send(
          '<h2>Invalid cancellation action.</h2>'
        );

      }


      /* -----------------------------------------
         VERIFY TOKEN
      ----------------------------------------- */

      const tokenData =
        verifyCancellationActionToken(
          token
        );


      if (
        !tokenData
      ) {

        console.log(
          'MERCHANT ACTION TOKEN INVALID'
        );


        return res.status(401).send(
          `
          <html>
          <body
            style="
              font-family:Arial;
              text-align:center;
              padding:60px;
            "
          >
            <h2>Link expired or invalid.</h2>
            <p>
              Please use the latest cancellation
              email.
            </p>
          </body>
          </html>
          `
        );

      }


      const orderId =
        tokenData.orderId;


      const customerId =
        tokenData.customerId;


      console.log(
        'ACTION ORDER ID:',
        orderId
      );


      console.log(
        'ACTION CUSTOMER ID:',
        customerId
      );


      /* -----------------------------------------
         GET CUSTOMER ORDERS
      ----------------------------------------- */

      const customer =
        await getCustomerOrders(
          customerId
        );


      if (
        !customer
      ) {

        return res.status(404).send(
          '<h2>Customer not found.</h2>'
        );

      }


      /* -----------------------------------------
         FIND ORDER
      ----------------------------------------- */

      const order =
        customer.orders.nodes.find(
          function (item) {

            return (

              safeString(
                item.legacyResourceId
              ) ===
              safeString(orderId)

              ||

              safeString(
                item.id
              ) ===
              safeString(orderId)

              ||

              normalizeOrderValue(
                item.name
              ) ===
              normalizeOrderValue(
                orderId
              )

            );

          }
        );


      if (
        !order
      ) {

        return res.status(404).send(
          '<h2>Order not found.</h2>'
        );

      }


      console.log(
        'ACTION ORDER FOUND:',
        order.name
      );


      const existingTags =
        order.tags || [];


      /* -----------------------------------------
         ALREADY PROCESSED
      ----------------------------------------- */

      if (
        existingTags.includes(
          'animesense-cancel-approved'
        )
      ) {

        return res.status(200).send(
          `
          <html>
          <body
            style="
              font-family:Arial;
              text-align:center;
              padding:60px;
            "
          >
            <h2>Cancellation already approved.</h2>
            <p>
              Order ${escapeHtml(order.name)}
              has already been approved.
            </p>
          </body>
          </html>
          `
        );

      }


      if (
        existingTags.includes(
          'animesense-cancel-rejected'
        )
      ) {

        return res.status(200).send(
          `
          <html>
          <body
            style="
              font-family:Arial;
              text-align:center;
              padding:60px;
            "
          >
            <h2>Cancellation already rejected.</h2>
            <p>
              Order ${escapeHtml(order.name)}
              has already been rejected.
            </p>
          </body>
          </html>
          `
        );

      }


      if (
        !existingTags.includes(
          'animesense-cancel-requested'
        )
      ) {

        return res.status(400).send(
          `
          <html>
          <body
            style="
              font-family:Arial;
              text-align:center;
              padding:60px;
            "
          >
            <h2>No active cancellation request.</h2>
            <p>
              This order does not currently have
              an active AnimeSense cancellation request.
            </p>
          </body>
          </html>
          `
        );

      }


      /* =================================================
         DECISION: QIKINK NOT CANCELLED
      ================================================= */

      if (
        decision ===
        'not_cancelled'
      ) {

        console.log(
          'MERCHANT SELECTED: QIKINK NOT CANCELLED'
        );


        await updateShopifyOrderTags(
          order.id,
          [
            'animesense-cancel-rejected'
          ]
        );


        console.log(
          'CANCELLATION REQUEST REJECTED'
        );


        return res.status(200).send(
          `
          <html>

          <head>

            <meta
              name="viewport"
              content="width=device-width, initial-scale=1.0"
            >

            <title>
              AnimeSense Cancellation
            </title>

          </head>

          <body
            style="
              margin:0;
              background:#f4f4f4;
              font-family:Arial,Helvetica,sans-serif;
              text-align:center;
              padding:50px 20px;
            "
          >

            <div
              style="
                max-width:500px;
                margin:auto;
                background:#ffffff;
                padding:35px;
                border-radius:10px;
                border:1px solid #dddddd;
              "
            >

              <h1
                style="
                  margin-top:0;
                "
              >
                Cancellation Rejected
              </h1>

              <p
                style="
                  color:#555555;
                  line-height:1.6;
                "
              >
                Qikink was not cancelled.
                The Shopify order remains active.
              </p>

              <p>
                <strong>
                  Order:
                </strong>
                ${escapeHtml(order.name)}
              </p>

            </div>

          </body>

          </html>
          `
        );

      }


      /* =================================================
         DECISION: QIKINK CANCELLED
      ================================================= */

      console.log(
        'MERCHANT SELECTED: QIKINK CANCELLED'
      );


      /* -----------------------------------------
         SHOPIFY ORDER ALREADY CANCELLED?
      ----------------------------------------- */

      if (
        order.cancelledAt
      ) {

        return res.status(400).send(
          `
          <html>
          <body
            style="
              font-family:Arial;
              text-align:center;
              padding:60px;
            "
          >
            <h2>
              Shopify order is already cancelled.
            </h2>
          </body>
          </html>
          `
        );

      }


      /* -----------------------------------------
         TEST MODE
      ----------------------------------------- */

      if (
        TEST_MODE
      ) {

        console.log(
          'TEST MODE: SHOPIFY ORDER WILL NOT BE CANCELLED'
        );


        await updateShopifyOrderTags(
          order.id,
          [
            'animesense-cancel-approved'
          ]
        );


        console.log(
          'TEST MODE: APPROVED TAG ADDED'
        );


        return res.status(200).send(
          `
          <html>

          <head>

            <meta
              name="viewport"
              content="width=device-width, initial-scale=1.0"
            >

            <title>
              AnimeSense Cancellation
            </title>

          </head>

          <body
            style="
              margin:0;
              background:#f4f4f4;
              font-family:Arial,Helvetica,sans-serif;
              text-align:center;
              padding:50px 20px;
            "
          >

            <div
              style="
                max-width:500px;
                margin:auto;
                background:#ffffff;
                padding:35px;
                border-radius:10px;
                border:1px solid #dddddd;
              "
            >

              <h1
                style="
                  margin-top:0;
                "
              >
                Qikink Cancellation Confirmed
              </h1>


              <p
                style="
                  color:#555555;
                  line-height:1.6;
                "
              >
                The cancellation was approved
                successfully.
              </p>


              <p>
                <strong>
                  Order:
                </strong>

                ${escapeHtml(order.name)}
              </p>


              <div
                style="
                  margin-top:20px;
                  padding:15px;
                  background:#fff8e1;
                  border-radius:6px;
                "
              >

                <strong>
                  TEST MODE
                </strong>

                <br><br>

                Shopify order was NOT cancelled.

              </div>

            </div>

          </body>

          </html>
          `
        );

      }


      /* -----------------------------------------
         REFUND DECISION
      ----------------------------------------- */

      const financialStatus =
        safeString(
          order.displayFinancialStatus
        ).toUpperCase();


      const isPrepaid =
        financialStatus ===
          'PAID' ||

        financialStatus ===
          'PARTIALLY_PAID';


      const refund =
        isPrepaid;


      console.log(
        'SHOPIFY FINANCIAL STATUS:',
        financialStatus
      );


      console.log(
        'SHOPIFY REFUND REQUIRED:',
        refund
      );


      /* -----------------------------------------
         CANCEL SHOPIFY
      ----------------------------------------- */

      await cancelShopifyOrder(
        order.id,
        refund,
        false
      );


      console.log(
        'SHOPIFY ORDER CANCELLATION VERIFIED'
      );


      /* -----------------------------------------
         APPROVED TAG
      ----------------------------------------- */

      await updateShopifyOrderTags(
        order.id,
        [
          'animesense-cancel-approved'
        ]
      );


      console.log(
        'APPROVED TAG ADDED'
      );


      return res.status(200).send(
        `
        <html>

        <head>

          <meta
            name="viewport"
            content="width=device-width, initial-scale=1.0"
          >

          <title>
            AnimeSense Cancellation
          </title>

        </head>

        <body
          style="
            margin:0;
            background:#f4f4f4;
            font-family:Arial,Helvetica,sans-serif;
            text-align:center;
            padding:50px 20px;
          "
        >

          <div
            style="
              max-width:500px;
              margin:auto;
              background:#ffffff;
              padding:35px;
              border-radius:10px;
              border:1px solid #dddddd;
            "
          >

            <h1
              style="
                margin-top:0;
              "
            >
              Cancellation Completed
            </h1>


            <p
              style="
                color:#555555;
                line-height:1.6;
              "
            >
              Qikink cancellation was confirmed
              manually and the Shopify order has
              now been cancelled.
            </p>


            <p>
              <strong>
                Order:
              </strong>

              ${escapeHtml(order.name)}
            </p>


            <p>
              <strong>
                Refund:
              </strong>

              ${
                refund
                  ? 'Original payment refund requested.'
                  : 'No prepaid refund was issued.'
              }

            </p>

          </div>

        </body>

        </html>
        `
      );


    } catch (error) {

      console.error('');

      console.error(
        '=============================================='
      );

      console.error(
        'MERCHANT CANCELLATION ACTION ERROR'
      );

      console.error(
        '=============================================='
      );

      console.error(
        error &&
        error.stack
          ? error.stack
          : error
      );


      return res.status(500).send(
        `
        <html>

        <body
          style="
            font-family:Arial;
            text-align:center;
            padding:60px;
          "
        >

          <h2>
            Unable to process cancellation.
          </h2>

          <p>
            ${escapeHtml(
              error &&
              error.message
                ? error.message
                : 'Unknown error.'
            )}
          </p>

        </body>

        </html>
        `
      );

    }

  }
);


/* =========================================================
   ADMIN LOGIN
========================================================= */

app.post(
  '/api/admin/login',
  function (req, res) {

    const password =
      req.body &&
      req.body.password
        ? req.body.password
        : '';


    const adminPassword =
      process.env.ADMIN_PASSWORD || '';


    if (
      !adminPassword ||
      password !==
        adminPassword
    ) {

      return res.status(401).json({

        ok:
          false,

        error:
          'Invalid admin password.'

      });

    }


    return res.status(200).json({

      ok:
        true

    });

  }
);


/* =========================================================
   ADMIN CANCELLATION LIST
========================================================= */

app.get(
  '/api/admin/cancellations',
  async function (req, res) {

    try {
      const adminPassword = process.env.ADMIN_PASSWORD || '';
      if (!adminPassword || req.get('x-admin-password') !== adminPassword) {
        return res.status(401).json({ ok: false, error: 'Admin password required.' });
      }


      const customerId =
        req.query.customer_id;


      if (
        !customerId
      ) {

        return res.status(400).json({

          ok:
            false,

          error:
            'customer_id is required.'

        });

      }


      const customer =
        await getCustomerOrders(
          customerId
        );


      if (
        !customer
      ) {

        return res.status(404).json({

          ok:
            false,

          error:
            'Customer not found.'

        });

      }


      const cancellations =
        customer.orders.nodes
          .filter(
            function (order) {

              return (

                order.tags &&

                (

                  order.tags.includes(
                    'animesense-cancel-requested'
                  )

                  ||

                  order.tags.includes(
                    'animesense-cancel-approved'
                  )

                  ||

                  order.tags.includes(
                    'animesense-cancel-rejected'
                  )

                )

              );

            }
          );


      return res.status(200).json({

        ok:
          true,

        cancellations:
          cancellations

      });


    } catch (error) {

      console.error(
        'ADMIN CANCELLATION LIST ERROR:',
        error &&
        error.message
          ? error.message
          : error
      );


      return res.status(500).json({

        ok:
          false,

        error:
          error &&
          error.message
            ? error.message
            : 'Unable to load cancellation requests.'

      });

    }

  }
);


/* =========================================================
   OLD ADMIN APPROVE ENDPOINT
   DISABLED
========================================================= */

app.post(
  '/api/admin/cancellations/approve',
  function (req, res) {

    return res.status(410).json({

      ok:
        false,

      error:
        'This admin approval endpoint has been disabled. Please use the QIKINK CANCELLED button in the cancellation email.'

    });

  }
);


/* =========================================================
   OLD ADMIN REJECT ENDPOINT
   DISABLED
========================================================= */

app.post(
  '/api/admin/cancellations/reject',
  function (req, res) {

    return res.status(410).json({

      ok:
        false,

      error:
        'This admin rejection endpoint has been disabled. Please use the QIKINK NOT CANCELLED button in the cancellation email.'

    });

  }
);


require('./checkout')({
  app,
  shopifyGraphQL,
  verifyAppProxySignature,
  axios,
  env: process.env
});


/* =========================================================
   LEGACY ENDPOINTS
========================================================= */

app.all(
  '/api/cancel',
  function (req, res) {

    res.status(410).json({

      ok:
        false,

      error:
        'This cancellation endpoint has been replaced. Please use the AnimeSense App Proxy cancellation endpoint.'

    });

  }
);


app.all(
  '/api/cancel-order',
  function (req, res) {

    res.status(410).json({

      ok:
        false,

      error:
        'This cancellation endpoint has been replaced. Please use the AnimeSense App Proxy cancellation endpoint.'

    });

  }
);


/* =========================================================
   GLOBAL ERROR HANDLER
========================================================= */

app.use(
  function (
    error,
    req,
    res,
    next
  ) {

    console.error(
      'GLOBAL ERROR:',
      error &&
      error.stack
        ? error.stack
        : error
    );


    if (
      res.headersSent
    ) {

      return next(error);

    }


    return res.status(500).json({

      ok:
        false,

      error:
        error &&
        error.message
          ? error.message
          : 'Internal server error.'

    });

  }
);


/* =========================================================
   START SERVER
========================================================= */

app.listen(
  PORT,
  function () {

    console.log('');

    console.log(
      '=============================================='
    );

    console.log(
      `ANIMESENSE BACKEND RUNNING ON PORT ${PORT}`
    );

    console.log(
      'ANIMESENSE TEST MODE:',
      TEST_MODE
    );

    console.log(
      'SHOPIFY API VERSION:',
      SHOPIFY_API_VERSION
    );

    console.log(
      'QIKINK ENVIRONMENT:',
      QIKINK_ENVIRONMENT
    );

    console.log(
      'QIKINK BASE URL:',
      QIKINK_BASE_URL
    );

    console.log(
      'QIKINK ORDER PREFIX:',
      QIKINK_ORDER_PREFIX
    );

    console.log(
      'QIKINK DASHBOARD:',
      QIKINK_DASHBOARD_URL
    );

    console.log(
      'ANIMESENSE BACKEND URL:',
      ANIMESENSE_BACKEND_URL
    );

    console.log(
      'EMAIL: RESEND HTTPS API MODE ENABLED'
    );

    console.log(
      'EMAIL: RESEND API KEY:',
      RESEND_API_KEY
        ? 'CONFIGURED'
        : 'NOT CONFIGURED'
    );

    console.log(
      'EMAIL: ADMIN EMAIL:',
      ADMIN_EMAIL
        ? 'CONFIGURED'
        : 'NOT CONFIGURED'
    );

    console.log(
      'EMAIL: RESEND FROM:',
      RESEND_FROM
    );

    console.log(
      '=============================================='
    );

    console.log('');

  }
);
