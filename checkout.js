'use strict';
/* AnimeSense custom checkout: routes used by the theme's checkout drawer. */
const crypto = require('crypto');

const FREE_SHIPPING_FROM = 1499;
const SHIPPING_FEE = 50;
const PREPAID_OFF_PERCENT = 7.5; // instant discount on online payments, not on shipping
const PREPAID_METHODS = ['upi', 'card', 'wallet', 'netbanking'];
const STATES = {
  'andhra pradesh':'AP','arunachal pradesh':'AR','assam':'AS','bihar':'BR','chhattisgarh':'CG','goa':'GA',
  'gujarat':'GJ','haryana':'HR','himachal pradesh':'HP','jharkhand':'JH','karnataka':'KA','kerala':'KL',
  'madhya pradesh':'MP','maharashtra':'MH','manipur':'MN','meghalaya':'ML','mizoram':'MZ','nagaland':'NL',
  'odisha':'OR','punjab':'PB','rajasthan':'RJ','sikkim':'SK','tamil nadu':'TN','telangana':'TS','tripura':'TR',
  'uttar pradesh':'UP','uttarakhand':'UK','west bengal':'WB','delhi':'DL','jammu and kashmir':'JK',
  'ladakh':'LA','puducherry':'PY'
};

module.exports = function registerCheckout({ app, shopifyGraphQL, verifyAppProxySignature, axios, env }) {
  const keyId = String(env.RAZORPAY_KEY_ID || '').trim();
  const keySecret = String(env.RAZORPAY_KEY_SECRET || '').trim();
  const inFlight = new Map(); // payment id -> order promise (stops double orders)

  const text = (v, max = 200) => String(v == null ? '' : v).trim().slice(0, max);
  const money = set => Number(set.shopMoney.amount);
  const fail = message => Object.assign(new Error(message), { customer: true });

  function phone(value) {
    const d = text(value).replace(/\D/g, '');
    const local = d.length === 12 && d.startsWith('91') ? d.slice(2) : d.replace(/^0/, '');
    if (local.length !== 10) throw fail('Please enter a valid 10 digit mobile number.');
    return '+91' + local;
  }

  /* Builds the Shopify draft order. Prices always come from Shopify, never from the browser. */
  function buildInput(body, customerId) {
    const c = body.customer || {};
    const a = body.shippingAddress || {};
    const lineItems = (Array.isArray(body.items) ? body.items : []).map(i => {
      const quantity = Number(i.quantity);
      if (!/^gid:\/\/shopify\/ProductVariant\/\d+$/.test(i.variantId) || !Number.isInteger(quantity) || quantity < 1 || quantity > 50) {
        throw fail('Your cart has an invalid item. Please refresh and try again.');
      }
      return { variantId: i.variantId, quantity };
    });
    if (!lineItems.length) throw fail('Your cart is empty.');
    const provinceCode = STATES[text(a.state).toLowerCase()];
    if (!provinceCode) throw fail('Please select your state.');
    if (!/^\d{6}$/.test(text(a.postalCode))) throw fail('Please enter a valid 6 digit PIN code.');
    if (!text(a.address1) || !text(a.city)) throw fail('Please enter your complete address.');
    if (!/^\S+@\S+\.\S+$/.test(text(c.email))) throw fail('Please enter a valid email address.');

    const [first, ...rest] = text(a.recipientName || c.firstName).split(/\s+/);
    const address = {
      firstName: first, lastName: rest.join(' ') || text(c.lastName) || '.',
      address1: text(a.address1), address2: text(a.address2), city: text(a.city),
      provinceCode, zip: text(a.postalCode), countryCode: 'IN', phone: phone(a.phone || c.phone)
    };
    const input = {
      lineItems, email: text(c.email), shippingAddress: address, billingAddress: address,
      acceptAutomaticDiscounts: true
    };
    if (body.discountCode) input.discountCodes = [text(body.discountCode, 60)];
    // Only trust the customer ID that Shopify adds to the request.
    if (customerId) input.purchasingEntity = { customerId: 'gid://shopify/Customer/' + customerId };
    return input;
  }

  async function calculate(input, prepaid) {
    // A coupon never stacks with the prepaid offer.
    prepaid = prepaid && !(input.discountCodes || []).length;
    const query = `mutation Calc($input: DraftOrderInput!) {
      draftOrderCalculate(input: $input) {
        calculatedDraftOrder {
          subtotalPriceSet { shopMoney { amount } }
          totalPriceSet { shopMoney { amount } }
          lineItems { quantity originalUnitPriceSet { shopMoney { amount } } }
        }
        userErrors { message }
      }
    }`;
    const run = async i => {
      const r = (await shopifyGraphQL(query, { input: i })).draftOrderCalculate;
      if (r.userErrors.length) throw fail(r.userErrors.map(e => e.message).join('; '));
      return r.calculatedDraftOrder;
    };
    const first = await run(input);
    const net = money(first.subtotalPriceSet);
    const shipping = net >= FREE_SHIPPING_FROM ? 0 : SHIPPING_FEE;
    input.shippingLine = {
      title: shipping ? 'Standard Shipping' : 'Free Shipping',
      priceWithCurrency: { amount: shipping.toFixed(2), currencyCode: 'INR' }
    };
    if (prepaid) {
      input.appliedDiscount = { title: 'Prepaid 7.5% off', valueType: 'PERCENTAGE', value: PREPAID_OFF_PERCENT };
    }
    const final = await run(input);
    const payable = money(final.subtotalPriceSet);
    // Never charge an amount that doesn't match the promised discount.
    if (prepaid && Math.abs(payable - net * (1 - PREPAID_OFF_PERCENT / 100)) > 1) {
      console.error('PREPAID DISCOUNT MISMATCH:', net, payable);
      throw fail('The prepaid discount could not be applied with this cart. Please contact support.');
    }
    const subtotal = first.lineItems.reduce((s, l) => s + money(l.originalUnitPriceSet) * l.quantity, 0);
    return { subtotal, discount: Math.max(0, +(subtotal - (prepaid ? payable : net)).toFixed(2)), shipping, total: money(final.totalPriceSet) };
  }

  async function createOrder(input, { paymentPending, tags, note }) {
    const made = (await shopifyGraphQL(`mutation Create($input: DraftOrderInput!) {
      draftOrderCreate(input: $input) { draftOrder { id } userErrors { message } }
    }`, { input: { ...input, tags, note } })).draftOrderCreate;
    if (made.userErrors.length) throw fail(made.userErrors.map(e => e.message).join('; '));

    for (let attempt = 1; ; attempt++) {
      const done = (await shopifyGraphQL(`mutation Complete($id: ID!, $paymentPending: Boolean) {
        draftOrderComplete(id: $id, paymentPending: $paymentPending) {
          draftOrder { order { id name } } userErrors { message }
        }
      }`, { id: made.draftOrder.id, paymentPending })).draftOrderComplete;
      if (!done.userErrors.length) return done.draftOrder.order;
      const message = done.userErrors.map(e => e.message).join('; ');
      // Shopify may still be calculating a brand new draft.
      if (attempt >= 3 || !/calculat/i.test(message)) throw fail(message);
      await new Promise(r => setTimeout(r, 1500));
    }
  }

  async function razorpay(method, path, data) {
    const response = await axios({
      method, url: 'https://api.razorpay.com/v1' + path, data,
      auth: { username: keyId, password: keySecret }, timeout: 15000
    });
    return response.data;
  }

  /* Errors are sent with HTTP 200 because Shopify's app proxy can hide the body of error replies. */
  function route(path, handler) {
    app.post('/apps/animesense/checkout' + path, async (req, res) => {
      const state = {};
      try {
        if (!verifyAppProxySignature(req)) throw fail('Checkout could not verify this request. The app secret on the server does not match.');
        const customerId = /^\d+$/.test(req.query.logged_in_customer_id || '') ? req.query.logged_in_customer_id : '';
        res.json({ success: true, ...(await handler(req.body || {}, customerId, state)) });
      } catch (error) {
        console.error('CHECKOUT ERROR:', path, error.response ? JSON.stringify(error.response.data) : error.stack);
        res.json({
          success: false,
          paymentCaptured: Boolean(state.paymentCaptured),
          message: error.customer ? error.message : 'Checkout failed. Please try again.'
        });
      }
    });
  }

  route('/validate', async (body, customerId) => ({
    checkout: await calculate(buildInput(body, customerId), PREPAID_METHODS.includes(body.paymentMethod))
  }));

  route('/cod', async (body, customerId) => {
    const input = buildInput(body, customerId);
    const checkout = await calculate(input);
    const order = await createOrder(input, { paymentPending: true, tags: ['animesense-cod'], note: 'Cash on Delivery' });
    return { orderCreated: true, orderName: order.name, checkout };
  });

  route('/prepaid/create', async (body, customerId) => {
    if (!keyId || !keySecret) throw fail('Online payment is not set up yet. Please choose Cash on Delivery.');
    const checkout = await calculate(buildInput(body, customerId), true);
    const order = await razorpay('post', '/orders', {
      amount: Math.round(checkout.total * 100), currency: 'INR', receipt: 'as_' + Date.now()
    });
    return { orderId: order.id, keyId, amount: order.amount, currency: order.currency, checkout };
  });

  route('/prepaid/verify', async (body, customerId, state) => {
    const orderId = text(body.razorpayOrderId);
    const paymentId = text(body.razorpayPaymentId);
    if (!keySecret || !/^order_\w+$/.test(orderId) || !/^pay_\w+$/.test(paymentId)) throw fail('Payment details are missing.');
    const expected = crypto.createHmac('sha256', keySecret).update(orderId + '|' + paymentId).digest('hex');
    const given = Buffer.from(text(body.razorpaySignature));
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, Buffer.from(expected))) {
      throw fail('Payment verification failed.');
    }
    if (!inFlight.has(paymentId)) {
      const job = (async () => {
        const tag = 'rzp-' + paymentId;
        const found = (await shopifyGraphQL(`query Paid($q: String!) { orders(first: 1, query: $q) { nodes { id name } } }`, { q: `tag:'${tag}'` })).orders.nodes[0];
        if (found) return { order: found };
        let payment = await razorpay('get', '/payments/' + paymentId);
        if (payment.order_id !== orderId) throw fail('Payment verification failed.');
        state.paymentCaptured = true; // money may be held from here on
        const input = buildInput(body, customerId);
        const checkout = await calculate(input, true);
        if (payment.amount !== Math.round(checkout.total * 100)) throw fail('Payment amount does not match the cart. Please contact support.');
        if (payment.status === 'authorized') {
          payment = await razorpay('post', `/payments/${paymentId}/capture`, { amount: payment.amount, currency: 'INR' });
        }
        if (payment.status !== 'captured') throw fail('Payment was not completed.');
        const order = await createOrder(input, { paymentPending: false, tags: ['animesense-prepaid', tag], note: 'Razorpay payment ' + paymentId });
        return { order, checkout };
      })();
      inFlight.set(paymentId, job);
      job.catch(() => inFlight.delete(paymentId));
    } else {
      state.paymentCaptured = true;
    }
    const result = await inFlight.get(paymentId);
    return { orderCreated: true, paymentCaptured: true, orderName: result.order.name, checkout: result.checkout };
  });
};
