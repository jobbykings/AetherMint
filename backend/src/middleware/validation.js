const Joi = require('joi');

// Custom validation functions
const validateStellarPublicKey = (value, helpers) => {
  try {
    if (!value || typeof value !== 'string') {
      return helpers.error('custom.invalidPublicKey');
    }
    if (value.length !== 56 || !value.startsWith('G')) {
      return helpers.error('custom.invalidPublicKey');
    }
    const base32Regex = /^[ABCDEFGHIJKLMNOPQRSTUVWXYZ234567]+$/;
    if (!base32Regex.test(value.substring(1))) {
      return helpers.error('custom.invalidPublicKey');
    }
    return value;
  } catch (error) {
    return helpers.error('custom.invalidPublicKey');
  }
};

const validateStellarAmount = (value, helpers) => {
  try {
    if (!value || typeof value !== 'string') {
      return helpers.error('custom.invalidAmount');
    }
    const amountRegex = /^\d+(\.\d{1,7})?$/;
    if (!amountRegex.test(value)) {
      return helpers.error('custom.invalidAmount');
    }
    const amount = parseFloat(value);
    if (amount <= 0) {
      return helpers.error('custom.invalidAmount');
    }
    const maxAmount = 9223372036854775807 / 10000000;
    if (amount > maxAmount) {
      return helpers.error('custom.amountTooLarge');
    }
    return value;
  } catch (error) {
    return helpers.error('custom.invalidAmount');
  }
};

// Extend Joi with custom validators BEFORE schemas use them
const customJoi = Joi.extend({
  type: 'string',
  base: Joi.string(),
  messages: {
    'stellarPublicKey': '{{#label}} must be a valid Stellar public key',
    'stellarAmount': '{{#label}} must be a valid Stellar amount',
  },
  rules: {
    stellarPublicKey: {
      validate: validateStellarPublicKey,
      args: [],
    },
    stellarAmount: {
      validate: validateStellarAmount,
      args: [],
    },
  },
});

// Use customJoi for all schemas below
const stringJoi = customJoi;

// Transaction validation schemas
const transactionSchemas = {
  credential_issuance: stringJoi.object({
    sourceAccount: stringJoi.string().stellarPublicKey().required(),
    secretKey: stringJoi.string().when('signatures', {
      is: stringJoi.exist(),
      then: stringJoi.optional(),
      otherwise: stringJoi.required(),
    }),
    signatures: stringJoi.array().items(stringJoi.object({
      publicKey: stringJoi.string().stellarPublicKey().required(),
      signature: stringJoi.string().required(),
    })).optional(),
    recipients: stringJoi.alternatives().try(
      stringJoi.array().items(stringJoi.object({
        address: stringJoi.string().stellarPublicKey().required(),
        amount: stringJoi.string().default('0'),
      })).min(1).max(50),
      stringJoi.object({
        address: stringJoi.string().stellarPublicKey().required(),
        amount: stringJoi.string().default('0'),
      })
    ).required(),
    credentialData: stringJoi.object().pattern(stringJoi.string(), stringJoi.any()).optional(),
    memoText: stringJoi.string().max(28).optional(),
    gasOptimization: stringJoi.object({
      strategy: stringJoi.string().valid('economy', 'standard', 'priority').default('standard'),
      estimatedFee: stringJoi.number().integer().min(100).required(),
      savings: stringJoi.number().integer().min(0).default(0),
      confidence: stringJoi.number().min(0).max(1).required(),
    }).required(),
  }),

  course_payment: stringJoi.object({
    sourceAccount: stringJoi.string().stellarPublicKey().required(),
    secretKey: stringJoi.string().when('signatures', {
      is: stringJoi.exist(),
      then: stringJoi.optional(),
      otherwise: stringJoi.required(),
    }),
    signatures: stringJoi.array().items(stringJoi.object({
      publicKey: stringJoi.string().stellarPublicKey().required(),
      signature: stringJoi.string().required(),
    })).optional(),
    merchantAccount: stringJoi.string().stellarPublicKey().required(),
    amount: stringJoi.string().stellarAmount().required(),
    asset: stringJoi.object({
      code: stringJoi.string().alphanum().min(1).max(12).required(),
      issuer: stringJoi.string().stellarPublicKey().required(),
    }).optional(),
    memoText: stringJoi.string().max(28).optional(),
    courseData: stringJoi.object({
      courseId: stringJoi.string().required(),
      userId: stringJoi.string().required(),
    }).optional(),
    gasOptimization: stringJoi.object({
      strategy: stringJoi.string().valid('economy', 'standard', 'priority', 'combined_payment', 'recurring_payment').required(),
      estimatedFee: stringJoi.number().integer().min(100).required(),
      savings: stringJoi.number().integer().min(0).default(0),
      confidence: stringJoi.number().min(0).max(1).required(),
    }).required(),
  }),

  smart_contract_interaction: stringJoi.object({
    sourceAccount: stringJoi.string().stellarPublicKey().required(),
    secretKey: stringJoi.string().when('signatures', {
      is: stringJoi.exist(),
      then: stringJoi.optional(),
      otherwise: stringJoi.required(),
    }),
    signatures: stringJoi.array().items(stringJoi.object({
      publicKey: stringJoi.string().stellarPublicKey().required(),
      signature: stringJoi.string().required(),
    })).optional(),
    contractId: stringJoi.string().required(),
    contractType: stringJoi.string().valid('soroban', 'traditional').default('soroban'),
    method: stringJoi.string().required(),
    args: stringJoi.array().items(stringJoi.any()).optional(),
    memoText: stringJoi.string().max(28).optional(),
    batchCalls: stringJoi.array().items(stringJoi.object({
      method: stringJoi.string().required(),
      args: stringJoi.array().items(stringJoi.any()).optional(),
    })).optional(),
    gasOptimization: stringJoi.object({
      strategy: stringJoi.string().valid('standard', 'batch_contract_calls').required(),
      estimatedFee: stringJoi.number().integer().min(100).required(),
      savings: stringJoi.number().integer().min(0).default(0),
      confidence: stringJoi.number().min(0).max(1).required(),
    }).required(),
  }),

  profile_update: stringJoi.object({
    sourceAccount: stringJoi.string().stellarPublicKey().required(),
    secretKey: stringJoi.string().when('signatures', {
      is: stringJoi.exist(),
      then: stringJoi.optional(),
      otherwise: stringJoi.required(),
    }),
    signatures: stringJoi.array().items(stringJoi.object({
      publicKey: stringJoi.string().stellarPublicKey().required(),
      signature: stringJoi.string().required(),
    })).optional(),
    userId: stringJoi.string().required(),
    updatedFields: stringJoi.object().pattern(stringJoi.string(), stringJoi.any()).required(),
    accountOptions: stringJoi.object({
      inflationDest: stringJoi.string().stellarPublicKey().optional(),
      clearFlags: stringJoi.number().integer().min(0).max(255).optional(),
      setFlags: stringJoi.number().integer().min(0).max(255).optional(),
      masterWeight: stringJoi.number().integer().min(0).max(255).optional(),
      lowThreshold: stringJoi.number().integer().min(0).max(255).optional(),
      medThreshold: stringJoi.number().integer().min(0).max(255).optional(),
      highThreshold: stringJoi.number().integer().min(0).max(255).optional(),
      homeDomain: stringJoi.string().max(32).optional(),
      signer: stringJoi.object({
        ed25519PublicKey: stringJoi.string().stellarPublicKey().required(),
        weight: stringJoi.number().integer().min(1).max(255).required(),
      }).optional(),
    }).optional(),
    gasOptimization: stringJoi.object({
      strategy: stringJoi.string().valid('economy', 'standard', 'bulk_update').required(),
      estimatedFee: stringJoi.number().integer().min(100).required(),
      savings: stringJoi.number().integer().min(0).default(0),
      confidence: stringJoi.number().min(0).max(1).required(),
    }).required(),
  }),
};

// Base transaction submission schema
const transactionSubmissionSchema = stringJoi.object({
  type: stringJoi.string().valid(
    'credential_issuance',
    'course_payment', 
    'smart_contract_interaction',
    'profile_update'
  ).required(),
  payload: stringJoi.when('type', {
    switch: [
      {
        is: 'credential_issuance',
        then: transactionSchemas.credential_issuance.required(),
      },
      {
        is: 'course_payment',
        then: transactionSchemas.course_payment.required(),
      },
      {
        is: 'smart_contract_interaction',
        then: transactionSchemas.smart_contract_interaction.required(),
      },
      {
        is: 'profile_update',
        then: transactionSchemas.profile_update.required(),
      },
    ],
  }),
  priority: stringJoi.string().valid('critical', 'high', 'medium', 'low').default('medium'),
  userId: stringJoi.string().required(),
  dependencies: stringJoi.array().items(stringJoi.string().uuid()).max(10).optional(),
});

// Bulk transaction submission schema
const bulkTransactionSchema = stringJoi.object({
  transactions: stringJoi.array().items(
    stringJoi.object({
      type: stringJoi.string().valid(
        'credential_issuance',
        'course_payment',
        'smart_contract_interaction', 
        'profile_update'
      ).required(),
      payload: stringJoi.when('type', {
        switch: [
          {
            is: 'credential_issuance',
            then: transactionSchemas.credential_issuance.required(),
          },
          {
            is: 'course_payment',
            then: transactionSchemas.course_payment.required(),
          },
          {
            is: 'smart_contract_interaction',
            then: transactionSchemas.smart_contract_interaction.required(),
          },
          {
            is: 'profile_update',
            then: transactionSchemas.profile_update.required(),
          },
        ],
      }),
      priority: stringJoi.string().valid('critical', 'high', 'medium', 'low').default('medium'),
      dependencies: stringJoi.array().items(stringJoi.string().uuid()).max(10).optional(),
    })
  ).min(1).max(100).required(),
  options: stringJoi.object({
    batchSize: stringJoi.number().integer().min(1).max(50).default(10),
    continueOnError: stringJoi.boolean().default(false),
    priority: stringJoi.string().valid('critical', 'high', 'medium', 'low').optional(),
  }).optional(),
});

// Query parameter schemas
const querySchemas = {
  pagination: stringJoi.object({
    page: stringJoi.number().integer().min(1).default(1),
    limit: stringJoi.number().integer().min(1).max(100).default(20),
  }),
  transactionFilter: stringJoi.object({
    status: stringJoi.string().valid('queued', 'processing', 'completed', 'failed', 'cancelled').optional(),
    type: stringJoi.string().valid(
      'credential_issuance',
      'course_payment',
      'smart_contract_interaction',
      'profile_update'
    ).optional(),
    priority: stringJoi.string().valid('critical', 'high', 'medium', 'low').optional(),
    dateFrom: stringJoi.date().iso().optional(),
    dateTo: stringJoi.date().iso().min(stringJoi.ref('dateFrom')).optional(),
  }),
  analytics: stringJoi.object({
    timeRange: stringJoi.string().valid('1h', '24h', '7d', '30d').default('24h'),
    userId: stringJoi.string().uuid().optional(),
    type: stringJoi.string().valid(
      'credential_issuance',
      'course_payment',
      'smart_contract_interaction',
      'profile_update'
    ).optional(),
    groupBy: stringJoi.string().valid('hour', 'day', 'type', 'status').default('hour'),
  }),
};

// Validation middleware factory
const validate = (schema, source = 'body') => {
  return (req, res, next) => {
    const { error, value } = schema.validate(req[source], {
      abortEarly: false,
      allowUnknown: false,
      stripUnknown: true,
    });

    if (error) {
      const errors = error.details.map(detail => ({
        field: detail.path.join('.'),
        message: detail.message,
        value: detail.context.value,
      }));

      return res.status(400).json({
        success: false,
        message: 'Validation failed',
        errors,
      });
    }

    req[source] = value;
    next();
  };
};

// Specific validation middleware functions
const validateTransaction = validate(transactionSubmissionSchema);
const validateBulkTransaction = validate(bulkTransactionSchema);
const validatePaginationQuery = validate(querySchemas.pagination, 'query');
const validateTransactionFilter = validate(querySchemas.transactionFilter, 'query');
const validateAnalyticsQuery = validate(querySchemas.analytics, 'query');

// Advanced validation for complex scenarios
const validateTransactionDependencies = async (req, res, next) => {
  try {
    const { dependencies } = req.body;
    if (!dependencies || dependencies.length === 0) {
      return next();
    }
    const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    for (const depId of dependencies) {
      if (!uuidRegex.test(depId)) {
        return res.status(400).json({
          success: false,
          message: 'Invalid dependency ID format',
          error: `Dependency ${depId} is not a valid UUID`,
        });
      }
    }
    next();
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Dependency validation failed',
      error: error.message,
    });
  }
};

const validateUserTierLimits = async (req, res, next) => {
  try {
    const user = req.user;
    const { transactions } = req.body;
    if (!user || !user.role) {
      return next();
    }
    const securityConfig = require('../config/security');
    const roleKey = user.role === 'educator' ? 'instructor' : user.role;
    const limits = securityConfig.tiers[roleKey] || securityConfig.tiers.default;
    if (transactions && transactions.length > (limits.burst || 10)) {
      return res.status(429).json({
        success: false,
        message: 'Batch size exceeds tier limit',
        error: `Maximum ${limits.burst || 10} transactions per batch for ${user.role} role`,
        limit: limits.burst || 10,
        requested: transactions.length,
      });
    }
    next();
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Tier limit validation failed',
      error: error.message,
    });
  }
};

module.exports = {
  validateTransaction,
  validateBulkTransaction,
  validatePaginationQuery,
  validateTransactionFilter,
  validateAnalyticsQuery,
  validateTransactionDependencies,
  validateUserTierLimits,
  transactionSchemas,
  querySchemas,
  customJoi,
};
