import hashlib
import os
from datetime import datetime, timedelta

from google_auth_oauthlib.flow import Flow
from django.conf import settings
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny

from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from .models import GoogleSearchConsoleProject

from googleapiclient.discovery import build
from google.oauth2.credentials import Credentials

GOOGLE_CLIENT_ID = settings.GOOGLE_CLIENT_ID
GOOGLE_CLIENT_SECRET = settings.GOOGLE_CLIENT_SECRET

# ------------------ SIGNUP ------------------
class GetUrlView(APIView):
    permission_classes = [IsAuthenticated]
    authentication_classes = [SessionAuthentication, JWTAuthentication]
    def get(self, request):
        scopes = [
            'https://www.googleapis.com/auth/webmasters.readonly'
        ]

        client_config = {
            "web": {
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        }

        flow = Flow.from_client_config(client_config, scopes=scopes)
        flow.redirect_uri = settings.REDIRECT_URI
        passthrough_val = hashlib.sha256(os.urandom(1024)).hexdigest()

        authorization_url, state = flow.authorization_url(
            access_type='offline',
            state=passthrough_val,
            prompt='consent',
            include_granted_scopes='false',
        )

        # Store user ID and code_verifier in session for the callback
        request.session['google_oauth_user_id'] = request.user.id
        request.session['google_oauth_state'] = passthrough_val
        request.session['google_oauth_code_verifier'] = flow.code_verifier

        return Response({"authorization_url": authorization_url, "passthrough_val": passthrough_val}, status=status.HTTP_200_OK)


# ------------------ GET TOKEN ------------------


class GetTokenView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def get(self, request):
        """Handles the Google OAuth callback redirect."""
        from django.contrib.auth.models import User

        # Get the user from session (stored during GetUrlView)
        user_id = request.session.get('google_oauth_user_id')
        if not user_id:
            return Response({"detail": "Session expired. Please start the login flow again."},
                            status=status.HTTP_400_BAD_REQUEST)

        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return Response({"detail": "User not found."}, status=status.HTTP_404_NOT_FOUND)

        google_access_code = request.query_params.get("code")
        if not google_access_code:
            return Response({"detail": "No authorization code received from Google."},
                            status=status.HTTP_400_BAD_REQUEST)

        scopes = [
            'https://www.googleapis.com/auth/webmasters.readonly'
        ]

        client_config = {
            "web": {
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
            }
        }

        flow = Flow.from_client_config(client_config, scopes=scopes)
        flow.redirect_uri = settings.REDIRECT_URI
        flow.code_verifier = request.session.get('google_oauth_code_verifier')
        flow.fetch_token(code=google_access_code)
        refresh_token = flow.credentials.refresh_token

        # Create or update the token for the user
        GoogleSearchConsoleProject.objects.update_or_create(
            user=user,
            defaults={"refresh_token": refresh_token}
        )

        # Clean up session
        request.session.pop('google_oauth_user_id', None)
        request.session.pop('google_oauth_state', None)

        return Response({
            "connected": True,
            "user": user.username,
        }, status=status.HTTP_200_OK)


class ConnectAccountView(APIView):
    permission_classes = [IsAuthenticated]  # Require authentication
    authentication_classes = [SessionAuthentication, JWTAuthentication]  # Use JWT auth

    def post(self, request):

        user = request.user
        if not user or not user.is_authenticated:
            return Response({"detail": "Valid access token required."}, status=status.HTTP_401_UNAUTHORIZED)

        site_id = request.data.get("site_id")
        site_name = request.data.get("site_name")

        gt_obj = GoogleSearchConsoleProject.objects.get(user=user)
        gt_obj.site_id = site_id
        gt_obj.site_name = site_name
        gt_obj.save()  

        return Response({"message": "Customer ID attached successfully."}, status=status.HTTP_200_OK)



class DetachAccountView(APIView):
    permission_classes = [IsAuthenticated]  # Require authentication
    authentication_classes = [SessionAuthentication, JWTAuthentication]  # Use JWT auth
    
    def get(self, request):
        user = request.user
        if not user or not user.is_authenticated:
            return Response({"detail": "Valid access token required."}, status=status.HTTP_401_UNAUTHORIZED)
        gt_obj = GoogleSearchConsoleProject.objects.get(user=user)
        gt_obj.delete()
        return Response({"message": "Customer ID detached successfully."}, status=status.HTTP_200_OK)


class ListClientsView(APIView):
    permission_classes = [IsAuthenticated]  # Require authentication
    authentication_classes = [SessionAuthentication, JWTAuthentication]  # Use JWT auth

    def get(self, request):


        user = request.user
        if not user or not user.is_authenticated:
            return Response({"detail": "Valid access token required."}, status=status.HTTP_401_UNAUTHORIZED)

        gt_obj = GoogleSearchConsoleProject.objects.get(user=user)
        refresh_token = gt_obj.refresh_token

        
        if not all([GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, refresh_token]):
            raise ValueError("Missing required credentials")

        try:
            # Create credentials from refresh token
            creds = Credentials(
                token=None,
                refresh_token=refresh_token,
                client_id=GOOGLE_CLIENT_ID,
                client_secret=GOOGLE_CLIENT_SECRET,
                scopes=["https://www.googleapis.com/auth/webmasters.readonly"],
                token_uri="https://oauth2.googleapis.com/token"
            )

            # Build the Search Console service
            search_console_service = build('webmasters', 'v3', credentials=creds)
            
            # List all sites available to the authenticated user
            sites = search_console_service.sites().list().execute()
            
            sites_data = []
            

            if 'siteEntry' in sites:
                for site in sites['siteEntry']:

                    site_id = site['siteUrl']
                    site_name = site['siteUrl']
                    

                    if "sc-domain:" in site['siteUrl']:
                        site_name = site['siteUrl'].split("sc-domain:")
                        site_name = site_name[1]
                    
                    # Only include verified sites (permissionLevel: "siteOwner" or "siteFullUser")
                    if site['permissionLevel'] in ['siteOwner', 'siteFullUser']:
                        sites_data.append({
                            "site_id": site_id,
                            "site_name": site_name
                            })

            return Response(sites_data, status=status.HTTP_200_OK)
        
        except Exception as ex:
            print(f'Error occurred: {str(ex)}')
            raise


class SearchAnalyticsView(APIView):
    permission_classes = [IsAuthenticated]
    authentication_classes = [SessionAuthentication, JWTAuthentication]

    def post(self, request):
        user = request.user

        site_id = request.data.get("site_id")
        site_name = request.data.get("site_name")

        # Date range (default: last 28 days)
        start_date = request.data.get("start_date", (datetime.now() - timedelta(days=28)).strftime("%Y-%m-%d"))
        end_date = request.data.get("end_date", (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d"))

        # Dimensions: query, page, country, device, date
        dimensions = request.data.get("dimensions", ["query", "page"])

        # Number of rows to return (default 25, max 25000)
        row_limit = request.data.get("row_limit", 25)

        # Optional filters
        search_type = request.data.get("search_type", "web")  # web, image, video, news
        search_term = request.data.get("search_term")  # filter by keyword
        page_filter = request.data.get("page_filter")  # filter by page URL

        gt_obj = GoogleSearchConsoleProject.objects.get(user=user)
        refresh_token = gt_obj.refresh_token

        # Use site_id from request, or fall back to saved one
        if not site_id:
            site_id = gt_obj.site_id

        if not site_id:
            return Response({"detail": "site_id is required."}, status=status.HTTP_400_BAD_REQUEST)

        creds = Credentials(
            token=None,
            refresh_token=refresh_token,
            client_id=GOOGLE_CLIENT_ID,
            client_secret=GOOGLE_CLIENT_SECRET,
            scopes=["https://www.googleapis.com/auth/webmasters.readonly"],
            token_uri="https://oauth2.googleapis.com/token"
        )

        try:
            service = build('searchconsole', 'v1', credentials=creds)

            dimension_filter_groups = []
            filters = []

            if search_term:
                filters.append({
                    "dimension": "query",
                    "operator": "contains",
                    "expression": search_term,
                })

            if page_filter:
                filters.append({
                    "dimension": "page",
                    "operator": "contains",
                    "expression": page_filter,
                })

            if filters:
                dimension_filter_groups.append({"filters": filters})

            request_body = {
                "startDate": start_date,
                "endDate": end_date,
                "dimensions": dimensions,
                "rowLimit": row_limit,
                "type": search_type,
            }

            if dimension_filter_groups:
                request_body["dimensionFilterGroups"] = dimension_filter_groups

            # Main query with requested dimensions
            response = service.searchanalytics().query(
                siteUrl=site_id,
                body=request_body
            ).execute()

            rows = response.get("rows", [])
            results = []
            for row in rows:
                keys = row.get("keys", [])
                entry = {}
                for i, dim in enumerate(dimensions):
                    if i < len(keys):
                        entry[dim] = keys[i]
                entry["clicks"] = row.get("clicks", 0)
                entry["impressions"] = row.get("impressions", 0)
                entry["ctr"] = round(row.get("ctr", 0) * 100, 2)
                entry["position"] = round(row.get("position", 0), 1)
                results.append(entry)

            # Separate query for searchAppearance (can't be combined with other dimensions)
            sa_request_body = {
                "startDate": start_date,
                "endDate": end_date,
                "dimensions": ["searchAppearance"],
                "rowLimit": 25,
                "type": search_type,
            }
            if dimension_filter_groups:
                sa_request_body["dimensionFilterGroups"] = dimension_filter_groups

            sa_response = service.searchanalytics().query(
                siteUrl=site_id,
                body=sa_request_body
            ).execute()

            search_appearances = []
            for row in sa_response.get("rows", []):
                search_appearances.append({
                    "type": row.get("keys", [""])[0],
                    "clicks": row.get("clicks", 0),
                    "impressions": row.get("impressions", 0),
                    "ctr": round(row.get("ctr", 0) * 100, 2),
                    "position": round(row.get("position", 0), 1),
                })

            return Response({
                "site_id": site_id,
                "start_date": start_date,
                "end_date": end_date,
                "dimensions": dimensions,
                "search_term": search_term,
                "page_filter": page_filter,
                "total_results": len(results),
                "results": results,
                "search_appearances": search_appearances,
            }, status=status.HTTP_200_OK)

        except Exception as ex:
            return Response({"detail": str(ex)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

