/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafePayload (orderLinesData: string): boolean {
  try {
    JSON.parse(orderLinesData)
    return true
  } catch (e) {
    // Not valid JSON, continue to safety checks
  }

  // Normalize Unicode and hex escape sequences
  const normalized = orderLinesData
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))

  // Strict check on brackets for non-JSON payloads
  if (normalized.includes('[') || normalized.includes(']')) {
    return false
  }

  const blockedPatterns = [
    /\bconstructor\b/i,
    /__proto__/i,
    /\bprototype\b/i,
    /\bprocess\b/i,
    /\bglobal\b/i,
    /\bglobalThis\b/i,
    /\brequire\b/i,
    /\bchild_process\b/i,
    /\bexec\b/i,
    /\bspawn\b/i,
    /\bmainModule\b/i,
    /\bReflect\b/i,
    /\bObject\b/,
    /\bFunction\b/,
    /\bimport\b/i,
    /\beval\b/i,
    /\bwindow\b/i,
    /\bdocument\b/i,
    /\bparent\b/i,
    /\broot\b/i,
    /\bthis\b/i
  ]

  for (const pattern of blockedPatterns) {
    if (pattern.test(normalized)) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''

      if (!isSafePayload(orderLinesData)) {
        next(new Error('Blocked potentially malicious activity'))
        return
      }

      // If it is valid JSON, handle it safely without passing to vm sandbox
      try {
        JSON.parse(orderLinesData)
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
        return
      } catch (e) {
        // Not valid JSON, proceed to safe evaluation in sandbox
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
