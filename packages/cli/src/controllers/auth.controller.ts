import { LoginRequestDto, ResolveSignupTokenQueryDto } from '@n8n/api-types';
import { Logger } from '@n8n/backend-common';
import type { User, PublicUser } from '@n8n/db';
import { UserRepository, AuthenticatedRequest, GLOBAL_OWNER_ROLE } from '@n8n/db';
import { Body, Get, Post, Query, RestController } from '@n8n/decorators';
import { Container } from '@n8n/di';
import { isEmail } from 'class-validator';
import { Response } from 'express';

import { handleEmailLogin } from '@/auth';
import { AuthService } from '@/auth/auth.service';
import { RESPONSE_ERROR_MESSAGES } from '@/constants';
import { AuthError } from '@/errors/response-errors/auth.error';
import { BadRequestError } from '@/errors/response-errors/bad-request.error';
import { ForbiddenError } from '@/errors/response-errors/forbidden.error';
import { EventService } from '@/events/event.service';
import { License } from '@/license';
import { MfaService } from '@/mfa/mfa.service';
import { PostHogClient } from '@/posthog';
import { AuthlessRequest } from '@/requests';
import { UserService } from '@/services/user.service';
import {
	getCurrentAuthenticationMethod,
	isLdapCurrentAuthenticationMethod,
	isOidcCurrentAuthenticationMethod,
	isSamlCurrentAuthenticationMethod,
} from '@/sso.ee/sso-helpers';
import jwt from 'jsonwebtoken';

@RestController()
export class AuthController {
	constructor(
		private readonly logger: Logger,
		private readonly authService: AuthService,
		private readonly mfaService: MfaService,
		private readonly userService: UserService,
		private readonly license: License,
		private readonly userRepository: UserRepository,
		private readonly eventService: EventService,
		private readonly postHog?: PostHogClient,
	) {}

	/** Log in a user */
	@Post('/login', { skipAuth: true, rateLimit: true })
	async login(
		req: AuthlessRequest,
		res: Response,
		@Body payload: LoginRequestDto,
	): Promise<PublicUser | undefined> {
		const { emailOrLdapLoginId, password, mfaCode, mfaRecoveryCode } = payload;

		let user: User | undefined;

		let usedAuthenticationMethod = getCurrentAuthenticationMethod();

		if (usedAuthenticationMethod === 'email' && !isEmail(emailOrLdapLoginId)) {
			throw new BadRequestError('Invalid email address');
		}

		if (isSamlCurrentAuthenticationMethod() || isOidcCurrentAuthenticationMethod()) {
			// attempt to fetch user data with the credentials, but don't log in yet
			const preliminaryUser = await handleEmailLogin(emailOrLdapLoginId, password);
			// if the user is an owner, continue with the login
			if (
				preliminaryUser?.role.slug === GLOBAL_OWNER_ROLE.slug ||
				preliminaryUser?.settings?.allowSSOManualLogin
			) {
				user = preliminaryUser;
				usedAuthenticationMethod = 'email';
			} else {
				throw new AuthError('SSO is enabled, please log in with SSO');
			}
		} else if (isLdapCurrentAuthenticationMethod()) {
			const preliminaryUser = await handleEmailLogin(emailOrLdapLoginId, password);
			if (preliminaryUser?.role.slug === GLOBAL_OWNER_ROLE.slug) {
				user = preliminaryUser;
				usedAuthenticationMethod = 'email';
			} else {
				const { LdapService } = await import('@/ldap.ee/ldap.service.ee');
				user = await Container.get(LdapService).handleLdapLogin(emailOrLdapLoginId, password);
			}
		} else {
			user = await handleEmailLogin(emailOrLdapLoginId, password);
		}

		if (user) {
			if (user.mfaEnabled) {
				if (!mfaCode && !mfaRecoveryCode) {
					throw new AuthError('MFA Error', 998);
				}

				const isMfaCodeOrMfaRecoveryCodeValid = await this.mfaService.validateMfa(
					user.id,
					mfaCode,
					mfaRecoveryCode,
				);
				if (!isMfaCodeOrMfaRecoveryCodeValid) {
					throw new AuthError('Invalid mfa token or recovery code');
				}
			}

			// If user.mfaEnabled is enabled we checked for the MFA code, therefore it was used during this login execution
			this.authService.issueCookie(res, user, user.mfaEnabled, req.browserId);

			this.eventService.emit('user-logged-in', {
				user,
				authenticationMethod: usedAuthenticationMethod,
			});

			return await this.userService.toPublic(user, {
				posthog: this.postHog,
				withScopes: true,
				mfaAuthenticated: user.mfaEnabled,
			});
		}
		this.eventService.emit('user-login-failed', {
			authenticationMethod: usedAuthenticationMethod,
			userEmail: emailOrLdapLoginId,
			reason: 'wrong credentials',
		});
		throw new AuthError('Wrong username or password. Do you have caps lock on?');
	}

	/** Check if the user is already logged in */
	@Get('/login', {
		allowSkipMFA: true,
	})
	async currentUser(req: AuthenticatedRequest): Promise<PublicUser> {
		const user = await this.userService.toPublic(req.user, {
			posthog: this.postHog,
			withScopes: true,
			mfaAuthenticated: req.authInfo?.usedMfa,
		});

		const tenantId =
			(req as unknown as { cookies?: Record<string, string> }).cookies?.n8n_tenant_id ?? '';

		const extendedUser = {
			...user,
			tenant: tenantId ? { id: tenantId } : undefined,
		};

		return extendedUser as unknown as PublicUser;
	}

	/** Validate invite token to enable invitee to set up their account */
	@Get('/resolve-signup-token', { skipAuth: true })
	async resolveSignupToken(
		_req: AuthlessRequest,
		_res: Response,
		@Query payload: ResolveSignupTokenQueryDto,
	) {
		const { inviterId, inviteeId } = payload;
		const isWithinUsersLimit = this.license.isWithinUsersLimit();

		if (!isWithinUsersLimit) {
			this.logger.debug('Request to resolve signup token failed because of users quota reached', {
				inviterId,
				inviteeId,
			});
			throw new ForbiddenError(RESPONSE_ERROR_MESSAGES.USERS_QUOTA_REACHED);
		}

		const users = await this.userRepository.findManyByIds([inviterId, inviteeId]);

		if (users.length !== 2) {
			this.logger.debug(
				'Request to resolve signup token failed because the ID of the inviter and/or the ID of the invitee were not found in database',
				{ inviterId, inviteeId },
			);
			throw new BadRequestError('Invalid invite URL');
		}

		const invitee = users.find((user) => user.id === inviteeId);
		if (!invitee || invitee.password) {
			this.logger.error('Invalid invite URL - invitee already setup', {
				inviterId,
				inviteeId,
			});
			throw new BadRequestError('The invitation was likely either deleted or already claimed');
		}

		const inviter = users.find((user) => user.id === inviterId);
		if (!inviter?.email || !inviter?.firstName) {
			this.logger.error(
				'Request to resolve signup token failed because inviter does not exist or is not set up',
				{
					inviterId: inviter?.id,
				},
			);
			throw new BadRequestError('Invalid request');
		}

		this.eventService.emit('user-invite-email-click', { inviter, invitee });

		const { firstName, lastName } = inviter;
		return { inviter: { firstName, lastName } };
	}

	/** Log out a user */
	@Post('/logout')
	async logout(req: AuthenticatedRequest, res: Response) {
		await this.authService.invalidateToken(req);
		this.authService.clearCookie(res);
		return { loggedOut: true };
	}

	@Post('/external-login', { skipAuth: true, rateLimit: true })
	async externalLogin(req: AuthlessRequest, res: Response): Promise<PublicUser | undefined> {
		this.logger.info('External login - incoming request', {
			headers: req.headers,
			body: req.body,
			method: req.method,
			url: req.url,
		});

		// 1️⃣ Get token from Authorization header
		const authHeader = req.headers.authorization;
		if (!authHeader || !authHeader.startsWith('Bearer ')) {
			this.logger.error('Missing or invalid Authorization header', { authHeader });
			throw new AuthError('Missing or invalid Authorization header');
		}

		const token = authHeader.slice('Bearer '.length).trim();

		this.logger.info('External login - extracted bearer token', {
			tokenSample: token.substring(0, 30) + '...',
		});

		const externalJwtSecret = process.env.EXTERNAL_JWT_SECRET;

		type ExternalJwtPayload = {
			user_id?: string | number;
			sub?: string | number;
			email?: string;
			tenant?: {
				id: string;
				slug: string;
			};
			teams?: Array<{ id: string | number; slug: string }>;
			roles?: string[];
			groups?: unknown[];
			svc?: boolean;
		} & jwt.JwtPayload;

		// 🔍 Decode (for logging) – does NOT need the secret
		try {
			const decoded = jwt.decode(token, { complete: true }) as {
				header: unknown;
				payload: unknown;
			} | null;

			this.logger.info('External JWT decoded (no verify)', {
				header: decoded?.header,
				payload: decoded?.payload,
			});
		} catch (error) {
			this.logger.error('Failed to decode external JWT (non-fatal)', {
				error: (error as Error).message,
			});
		}

		// 2️⃣ Verify token ONLY IF secret is set, otherwise skip for POC
		let payload: ExternalJwtPayload = {} as ExternalJwtPayload;

		if (externalJwtSecret) {
			try {
				payload = jwt.verify(token, externalJwtSecret, {
					algorithms: ['HS256'],
				}) as ExternalJwtPayload;

				this.logger.info('External JWT payload after verify', {
					payload,
					user_id: payload.user_id,
					sub: payload.sub,
				});
			} catch (error) {
				this.logger.error('Failed to verify external JWT', {
					error: (error as Error).message,
				});
				throw new AuthError('Invalid external token');
			}
		} else {
			this.logger.warn(
				'EXTERNAL_JWT_SECRET is not set; skipping JWT verify and using decode-only for POC',
			);

			const decodedPayload = jwt.decode(token) as ExternalJwtPayload | null;
			if (decodedPayload) {
				payload = decodedPayload;
			}
		}

		const externalUserId = String(payload.user_id ?? payload.sub ?? '');
		this.logger.info('External user id resolved (may be empty in POC)', { externalUserId });

		// 3️⃣ Use instance owner from DB (this matches the JSON you pasted)
		const owner = await this.userRepository.findOne({
			where: { role: { slug: GLOBAL_OWNER_ROLE.slug } },
			relations: ['role'],
		});

		if (!owner) {
			this.logger.error('External login: instance owner not found in n8n');
			throw new AuthError('Instance owner not found in n8n');
		}

		this.logger.info('External login: mapped external user to instance owner', {
			externalUserId,
			n8nUserId: owner.id,
			email: owner.email,
		});

		// 4️⃣ Issue n8n auth cookie
		this.authService.issueCookie(res, owner, owner.mfaEnabled, req.browserId);

		// 5️⃣ Emit event
		this.eventService.emit('user-logged-in', {
			user: owner,
			authenticationMethod: 'email',
		});

		// 6️⃣ Build public user
		const publicUser = await this.userService.toPublic(owner, {
			posthog: this.postHog,
			withScopes: true,
			mfaAuthenticated: owner.mfaEnabled,
		});

		// 7️⃣ Append external claims (if any)
		const extendedUser = {
			...publicUser,
			user_id: payload.user_id ?? payload.sub ?? '',
			tenant: payload.tenant ?? { id: '', slug: '' },
			teams: payload.teams ?? [],
			roles: payload.roles ?? [],
			groups: payload.groups ?? [],
			svc: payload.svc ?? false,
		};
		const tenantId = payload.tenant?.id ?? '';

		res.cookie('n8n_tenant_id', tenantId, {
			path: '/',
			sameSite: 'lax',
			secure: req.secure ?? false,
			httpOnly: false,
		});

		return extendedUser as unknown as PublicUser;
	}
}
